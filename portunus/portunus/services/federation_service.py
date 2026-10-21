"""
Short-lived upstream tokens minted from federation roles.

Minting has two independent parts:

1. Identity proof (:class:`StsFederationService`): with the caller's own
   credentials, assume the secret's federation role, then have that session
   request an STS web identity token. The result is a signed JWT whose subject
   is the federation role. A secret with an identity role has the federation
   session assume it and request the token instead, so the subject is the
   identity role.
2. Exchange: trade the JWT for a provider bearer token. Each provider has an
   adapter with the same ``exchange(proof, secret)`` shape.
   :class:`AnthropicTokenExchange`, :class:`OpenAiTokenExchange`,
   :class:`OpenRouterTokenExchange`, :class:`DoublewordTokenExchange` and
   :class:`AzureTokenExchange` post the JWT to the provider's token
   endpoint; :class:`GcpTokenExchange` trades it at Google STS and
   impersonates a service account with the result.

:class:`TokenMintService` pairs each secret type with its proof and adapter.
"""

import asyncio
import base64
import json
import logging
import re
import urllib.parse
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional, Protocol, Sequence

import httpx
from aiobotocore.config import AioConfig
from aiobotocore.session import AioSession, get_session
from botocore.exceptions import BotoCoreError, ClientError
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from portunus.config import FederationConfig, config
from portunus.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CredentialsError,
    UpstreamServiceError,
)
from portunus.models import (
    AnthropicWifSecret,
    AwsCredentials,
    AzureWifSecret,
    DoublewordWifSecret,
    GcpWifSecret,
    MintSecretBase,
    OpenAiWifSecret,
    OpenRouterWifSecret,
    PrincipalInfo,
)
from portunus.services.xray_service import capture_async

logger = logging.getLogger("api.access")

JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ANTHROPIC_TOKEN_URL = "https://api.anthropic.com/v1/oauth/token"
TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
# The algorithms STS GetWebIdentityToken signs with.
SigningAlgorithm = Literal["RS256", "ES384"]
# The session must outlive the identity token by more than the call latency:
# GetWebIdentityToken rejects a DurationSeconds longer than the session's
# remaining lifetime (SessionDurationEscalationException), so a 900 s session
# cannot issue a 900 s token. Keep this above every identity token lifetime.
FEDERATION_SESSION_SECONDS = 3600
IDENTITY_TOKEN_SECONDS = 900
# OpenAI tokens never outlive the identity token; Anthropic's are capped at
# twice its remaining life. Both settle at roughly 30-minute provider tokens.
OPENAI_IDENTITY_TOKEN_SECONDS = 1800
IDENTITY_TOKEN_SIGNING_ALGORITHM: SigningAlgorithm = "RS256"
# OpenAI: "Use ES384 unless your environment requires RS256 compatibility."
OPENAI_IDENTITY_TOKEN_SIGNING_ALGORITHM: SigningAlgorithm = "ES384"
OPENAI_TOKEN_URL = "https://auth.openai.com/oauth/token"
# OpenRouter verifies ES256 or RS256 subject tokens; of the algorithms STS
# signs with, only RS256 qualifies.
OPENROUTER_IDENTITY_TOKEN_SIGNING_ALGORITHM: SigningAlgorithm = "RS256"
# OpenRouter tokens live at most 15 minutes and never outlive the identity
# token, so a longer identity token buys nothing.
OPENROUTER_IDENTITY_TOKEN_SECONDS = 900
OPENROUTER_TOKEN_URL = "https://openrouter.ai/api/v1/oauth/token"
DOUBLEWORD_TOKEN_URL = "https://api.doubleword.ai/oauth/token"
# {tenant_id} is a GUID (AzureWifSecret), so it cannot alter the URL.
AZURE_TOKEN_URL = "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
CLIENT_CREDENTIALS_GRANT_TYPE = "client_credentials"
JWT_BEARER_CLIENT_ASSERTION_TYPE = (
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)
GOOGLE_STS_TOKEN_URL = "https://sts.googleapis.com/v1/token"
GOOGLE_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
# The only scope the federated token needs: calling generateAccessToken.
GOOGLE_IAM_SCOPE = "https://www.googleapis.com/auth/iam"
GOOGLE_IAM_CREDENTIALS_URL = (
    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
    "{service_account}:generateAccessToken"
)

# IAM's character classes are ASCII; re.ASCII keeps \w from admitting more.
# A path segment is IAM's path charset (printable ASCII) minus the "/"
# separator; a role name is IAM's role-name charset, at most 64 characters.
_IAM_PATH_SEGMENT = r"[!-.0-~]+"
_IAM_ROLE_ARN = re.compile(
    r"^arn:aws:iam::(?P<account_id>\d{12}):role"
    rf"(?P<path>/(?:{_IAM_PATH_SEGMENT}/)*)(?P<name>[\w+=,.@-]{{1,64}})$",
    re.ASCII,
)
_ROLE_SESSION_NAME = re.compile(r"^[\w+=,.@-]{2,64}$", re.ASCII)
# /authorise has a 9 s budget (app.py), and the caller's identity check and
# secret fetch run before minting starts. The per-call limits below add up to
# more than that, so mint() also has an overall deadline.
MINT_DEADLINE_SECONDS = 6
_STS_CLIENT_CONFIG = AioConfig(
    connect_timeout=2,
    read_timeout=3,
    retries={"max_attempts": 1, "mode": "standard"},
)
_EXCHANGE_TIMEOUT = httpx.Timeout(4.0)
# Two hops per mint (Google STS, then IAM Credentials) that, after AssumeRole,
# must fit inside MINT_DEADLINE_SECONDS.
_GCP_HOP_TIMEOUT = httpx.Timeout(3.0, connect=1.0)


@dataclass(frozen=True)
class FederationIdentity:
    """An assumed federation-role session acting for one caller.

    Attributes:
        credentials: The session's credentials: the identity role session's
            when ``identity_role_arn`` is set, else the federation session's
        role_arn: The federation role the caller assumed
        user: The caller's STS source identity, or its IAM role name when its
            session carries none
        principal: The caller's IAM role name (also the federation session's
            RoleSessionName)
        session: The caller's own RoleSessionName
        project: The caller's project, or "" when unknown
        identity_role_arn: The identity role assumed from the federation
            session, or None when the secret names none
    """

    credentials: AwsCredentials
    role_arn: str
    user: str
    principal: str
    session: str
    project: str
    identity_role_arn: Optional[str] = None


@dataclass(frozen=True)
class WebIdentityToken:
    """STS-signed JWT proving a federation identity to a provider."""

    token: str
    expires_at: datetime


@dataclass(frozen=True)
class MintedToken:
    """A provider bearer token and when it stops being valid."""

    token: str
    expires_at: datetime


def validate_federation_role_arn(
    arn: str,
    allowed_account_ids: Sequence[str],
    role_path_prefix: str,
    field: str = "federation_role_arn",
) -> None:
    """Reject federation role ARNs outside the deployment's allowed set.

    An accepted ARN is ``arn:aws:iam::<account>:role<prefix><name>`` where
    ``<account>`` is allowed, ``<prefix>`` is ``role_path_prefix`` and
    ``<name>`` is any further IAM path plus a role name.

    Args:
        arn: The secret's ``federation_role_arn`` or ``identity_role_arn``
        allowed_account_ids: Accounts a federation role may live in
        role_path_prefix: IAM path the role must sit under
        field: The secret field ``arn`` came from, for error messages

    Raises:
        AuthenticationError: Malformed ARN, account not allowed, or role path
            outside ``role_path_prefix``. Also when no accounts are allowed,
            which disables minting entirely.
    """
    if not allowed_account_ids:
        raise AuthenticationError(
            "Token minting is disabled: FEDERATION_ALLOWED_ACCOUNT_IDS is not set"
        )
    match = _IAM_ROLE_ARN.fullmatch(arn)
    if match is None:
        raise AuthenticationError(f"{field} is not an IAM role ARN")
    if match["account_id"] not in allowed_account_ids:
        raise AuthenticationError(f"{field} is not in an allowed account")
    if not match["path"].startswith(role_path_prefix):
        raise AuthenticationError(
            f"{field} is not under the {role_path_prefix} role path"
        )


def caller_role_name(principal: PrincipalInfo) -> str:
    """The caller's IAM role name, used as the federation RoleSessionName.

    Raises:
        CredentialsError: The caller is not an assumed role, or its role name
            is not usable as a session name.
    """
    prefix = "assumed-role/"
    if not principal.principal or not principal.principal.startswith(prefix):
        raise CredentialsError("Token minting requires an assumed-role caller")
    name = principal.principal[len(prefix) :]
    if not _ROLE_SESSION_NAME.fullmatch(name):
        raise CredentialsError("Caller role name is not a valid session name")
    return name


def caller_session(principal: PrincipalInfo) -> str:
    """The caller's own RoleSessionName.

    Raises:
        CredentialsError: The caller is not an assumed role.
    """
    if not principal.session_name:
        raise CredentialsError("Token minting requires an assumed-role caller")
    return principal.session_name


def caller_user(role_name: str, source_identity: Optional[str]) -> str:
    """The user: the caller's STS source identity, else its IAM role name."""
    return source_identity or role_name


def caller_project(principal: PrincipalInfo) -> str:
    """The caller's project, or "" when unknown."""
    project = principal.project
    # parse_identity_from_arn() reports a missing project as "unknown".
    if project is None or project == "unknown":
        return ""
    return project


def _unverified_claims(token: str) -> Optional[dict[str, object]]:
    """A JWT's payload, read without verification; None when it has none."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (IndexError, ValueError):
        return None
    return claims if isinstance(claims, dict) else None


def identity_token_id(token: str) -> Optional[str]:
    """The ``jti`` of a JWT, read from its payload without verification.

    Providers record the ``jti`` of the identity token they exchange, so it
    is the correlation id between their records and Portunus's. None when
    ``token`` is not a JWT or its payload carries no string ``jti``.
    """
    jti = (_unverified_claims(token) or {}).get("jti")
    return jti if isinstance(jti, str) else None


def _client_error_code(error: ClientError) -> str:
    return str(error.response.get("Error", {}).get("Code", ""))


class StsFederationService:
    """Identity-proof step: assume the federation role and issue STS JWTs.

    Every call uses a regional STS endpoint. GetWebIdentityToken is not served
    by the global endpoint, and a deployment's federation-role trust policy
    may pin the request to a specific VPC endpoint.
    """

    def __init__(
        self,
        boto_session: Optional[AioSession] = None,
        federation_config: Optional[FederationConfig] = None,
    ) -> None:
        self.boto_session = boto_session or get_session()
        self.federation_config = federation_config or config.federation

    def endpoint_url(self) -> str:
        """Resolve the STS endpoint for federation calls.

        Raises:
            ConfigurationError: No explicit endpoint and no region configured.
        """
        explicit = self.federation_config.sts_endpoint_url or config.aws.endpoint_url
        if explicit:
            return explicit
        region = self.boto_session.get_config_variable("region")
        if not region:
            raise ConfigurationError(
                "AWS region is required to build the regional STS endpoint"
            )
        return f"https://sts.{region}.amazonaws.com"

    async def _assume_role(
        self, credentials: AwsCredentials, role_arn: str, session_name: str
    ) -> tuple[AwsCredentials, Optional[str]]:
        """AssumeRole as ``credentials``; returns the session and source identity.

        STS errors propagate for the caller to map.
        """
        async with self.boto_session.create_client(
            "sts",
            aws_access_key_id=credentials.access_key_id,
            aws_secret_access_key=credentials.secret_access_key,
            aws_session_token=credentials.session_token,
            endpoint_url=self.endpoint_url(),
            config=_STS_CLIENT_CONFIG,
        ) as sts:
            response = await sts.assume_role(
                RoleArn=role_arn,
                RoleSessionName=session_name,
                DurationSeconds=FEDERATION_SESSION_SECONDS,
            )
        issued = response["Credentials"]
        return (
            AwsCredentials(
                access_key_id=issued["AccessKeyId"],
                secret_access_key=issued["SecretAccessKey"],
                session_token=issued["SessionToken"],
                expiration=issued["Expiration"],
            ),
            response.get("SourceIdentity"),
        )

    @capture_async()
    async def assume_federation_role(
        self, credentials: AwsCredentials, principal: PrincipalInfo, role_arn: str
    ) -> FederationIdentity:
        """Assume ``role_arn`` with the caller's credentials.

        Raises:
            CredentialsError: Caller credentials expired, the caller is not an
                assumed role, or its role name is not a valid session name.
            AuthenticationError: STS refused the assumption.
            UpstreamServiceError: STS could not be reached.
        """
        role_name = caller_role_name(principal)
        session = caller_session(principal)
        project = caller_project(principal)
        try:
            issued, source_identity = await self._assume_role(
                credentials, role_arn, role_name
            )
        except ClientError as e:
            code = _client_error_code(e)
            if code == "ExpiredToken":
                raise CredentialsError("AWS credentials have expired") from e
            logger.error(f"AssumeRole on federation role failed ({code}): {e}")
            raise AuthenticationError(
                f"Could not assume federation role ({code or 'unknown error'})"
            ) from e
        except BotoCoreError as e:
            logger.error(
                f"AssumeRole on federation role failed: {type(e).__name__}: {e}"
            )
            raise UpstreamServiceError("STS is unavailable") from e
        return FederationIdentity(
            credentials=issued,
            role_arn=role_arn,
            user=caller_user(role_name, source_identity),
            principal=role_name,
            session=session,
            project=project,
        )

    @capture_async()
    async def assume_identity_role(
        self, identity: FederationIdentity, role_arn: str
    ) -> FederationIdentity:
        """Assume ``role_arn`` from the federation session in ``identity``.

        The session name and duration are those of the federation session.
        The result carries the new session's credentials and otherwise keeps
        ``identity``'s fields, so identity tokens it requests name
        ``role_arn``.

        Raises:
            AuthenticationError: STS refused the assumption. An identity role
                whose trust policy does not allow ``sts:TagSession`` refuses
                sessions that carry inherited transitive session tags.
            UpstreamServiceError: STS could not be reached.
        """
        try:
            issued, _ = await self._assume_role(
                identity.credentials, role_arn, identity.principal
            )
        except ClientError as e:
            code = _client_error_code(e)
            logger.error(f"AssumeRole on identity role failed ({code}): {e}")
            raise AuthenticationError(
                f"Could not assume identity role ({code or 'unknown error'})"
            ) from e
        except BotoCoreError as e:
            logger.error(f"AssumeRole on identity role failed: {type(e).__name__}: {e}")
            raise UpstreamServiceError("STS is unavailable") from e
        return replace(identity, credentials=issued, identity_role_arn=role_arn)

    @capture_async()
    async def web_identity_token(
        self,
        identity: FederationIdentity,
        audience: str,
        signing_algorithm: SigningAlgorithm = IDENTITY_TOKEN_SIGNING_ALGORITHM,
        duration_seconds: int = IDENTITY_TOKEN_SECONDS,
    ) -> WebIdentityToken:
        """Issue a fresh STS-signed JWT for ``audience`` from ``identity``'s session.

        Providers treat the JWT ID as single-use, so callers must request a new
        token for every exchange rather than reuse one. ``signing_algorithm``
        is whichever the provider prefers. ``duration_seconds`` is the token's
        lifetime, which bounds the provider token's; STS accepts 60 to 3600 s
        and the value must fall inside the federation session's remaining life.

        Raises:
            ValueError: ``duration_seconds`` is outside STS's 60..3600 s range.
            AuthenticationError: STS refused to issue the token.
            UpstreamServiceError: STS could not be reached.
        """
        if not 60 <= duration_seconds <= 3600:
            raise ValueError(
                f"duration_seconds must be between 60 and 3600, got {duration_seconds}"
            )
        try:
            async with self.boto_session.create_client(
                "sts",
                aws_access_key_id=identity.credentials.access_key_id,
                aws_secret_access_key=identity.credentials.secret_access_key,
                aws_session_token=identity.credentials.session_token,
                endpoint_url=self.endpoint_url(),
                config=_STS_CLIENT_CONFIG,
            ) as sts:
                response = await sts.get_web_identity_token(
                    Audience=[audience],
                    SigningAlgorithm=signing_algorithm,
                    DurationSeconds=duration_seconds,
                )
        except ClientError as e:
            code = _client_error_code(e)
            logger.error(f"GetWebIdentityToken failed ({code}): {e}")
            raise AuthenticationError(
                f"Could not issue identity token ({code or 'unknown error'})"
            ) from e
        except BotoCoreError as e:
            logger.error(f"GetWebIdentityToken failed: {type(e).__name__}: {e}")
            raise UpstreamServiceError("STS is unavailable") from e
        return WebIdentityToken(
            token=response["WebIdentityToken"], expires_at=response["Expiration"]
        )


class _HttpTokenExchange:
    """Shared HTTP client and response handling for exchange adapters.

    Subclasses implement ``exchange(proof, secret)`` for their secret type
    and may override ``timeout``.
    """

    timeout: httpx.Timeout = _EXCHANGE_TIMEOUT

    def __init__(self, http_client: Optional[httpx.AsyncClient] = None) -> None:
        self._http_client = http_client

    @property
    def http_client(self) -> httpx.AsyncClient:
        """Shared client, created on first use so the pool outlives one call."""
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=self.timeout)
        return self._http_client

    async def aclose(self) -> None:
        """Close the HTTP client, if one was created."""
        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def _post_json(
        self,
        step: str,
        url: str,
        *,
        data: Optional[dict[str, str]] = None,
        json_body: Optional[dict[str, object]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> dict[str, object]:
        """POST a form or JSON body and return the JSON object in a 200 response.

        ``step`` names the call in messages and logs. Messages reach the
        client, so ``step`` must not carry secret fields; logs carry the
        response status and (truncated) body but never the request.

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response.
            AuthenticationError: Any other non-200 response, or a body that is
                not a JSON object.
        """
        try:
            response = await self.http_client.post(
                url, data=data, json=json_body, headers=headers
            )
        except httpx.HTTPError as e:
            # Not chained: the exception carries the request, whose body holds
            # the proof or federated token.
            logger.error(f"{step} failed: {type(e).__name__}: {e}")
            raise UpstreamServiceError(f"{step} is unavailable") from None
        if response.status_code != 200:
            logger.error(
                f"{step} returned HTTP {response.status_code}: {response.text[:500]}"
            )
            message = f"{step} returned HTTP {response.status_code}"
            if response.status_code >= 500 or response.status_code == 429:
                raise UpstreamServiceError(message)
            raise AuthenticationError(message)
        try:
            body = response.json()
        except ValueError as e:
            logger.error(f"{step} returned a malformed body")
            raise AuthenticationError(f"{step} returned a malformed response") from e
        if not isinstance(body, dict):
            logger.error(f"{step} returned a non-object body")
            raise AuthenticationError(f"{step} returned a malformed response")
        return body


class OAuthTokenResponse(BaseModel):
    """The fields of an OAuth 2.0 token response that minting uses.

    Providers add others (``token_type``, ``scope``, ``expires_at``), which
    are ignored.
    """

    model_config = ConfigDict(extra="ignore")

    access_token: str = Field(min_length=1)
    expires_in: int = Field(gt=0)

    def minted_token(self, requested_at: datetime) -> MintedToken:
        """The token, expiring ``expires_in`` seconds after ``requested_at``.

        ``requested_at`` is when the request was sent, so the expiry is never
        later than the provider's.
        """
        return MintedToken(
            token=self.access_token,
            expires_at=requested_at + timedelta(seconds=self.expires_in),
        )


def _parse_response[M: BaseModel](model: type[M], body: object, step: str) -> M:
    """Validate a 200 response body as ``model``.

    The body may hold a token, so it is not logged.

    Raises:
        AuthenticationError: The body does not fit ``model``.
    """
    try:
        return model.model_validate(body)
    except ValidationError:
        logger.error(f"{step} returned a malformed body")
        # Not chained: the ValidationError embeds the body, which may hold the
        # token, and would print it in any traceback.
        raise AuthenticationError(f"{step} returned a malformed response") from None


class GoogleAccessTokenResponse(BaseModel):
    """The fields of an IAM Credentials ``generateAccessToken`` response.

    ``expireTime`` is a Google ``Timestamp`` (RFC 3339 in UTC). Its
    nanoseconds are truncated to microseconds, never rounded up, so the
    expiry is never later than Google's.
    """

    model_config = ConfigDict(extra="ignore")

    accessToken: str = Field(min_length=1)
    expireTime: AwareDatetime

    def minted_token(self) -> MintedToken:
        """The token and Google's expiry."""
        return MintedToken(token=self.accessToken, expires_at=self.expireTime)


class AnthropicTokenExchange(_HttpTokenExchange):
    """Exchange adapter for Anthropic's RFC 7523 JWT-bearer token endpoint."""

    @capture_async(name="anthropic_exchange")
    async def exchange(self, proof: str, secret: AnthropicWifSecret) -> MintedToken:
        """POST the STS web identity token to ``ANTHROPIC_TOKEN_URL``.

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response.
            AuthenticationError: Any other non-200 response, or a response
                without ``access_token`` and ``expires_in``.
        """
        step = "Anthropic token exchange"
        requested_at = datetime.now(timezone.utc)
        json_body: dict[str, object] = {
            "grant_type": JWT_BEARER_GRANT_TYPE,
            "assertion": proof,
            "federation_rule_id": secret.federation_rule_id,
            "organization_id": secret.organization_id,
            "service_account_id": secret.service_account_id,
        }
        if secret.workspace_id is not None:
            json_body["workspace_id"] = secret.workspace_id
        body = await self._post_json(step, ANTHROPIC_TOKEN_URL, json_body=json_body)
        token = _parse_response(OAuthTokenResponse, body, step)
        return token.minted_token(requested_at)


class OpenAiTokenExchange(_HttpTokenExchange):
    """Exchange adapter for OpenAI's RFC 8693 token exchange endpoint."""

    @capture_async(name="openai_exchange")
    async def exchange(self, proof: str, secret: OpenAiWifSecret) -> MintedToken:
        """POST the STS web identity token to ``OPENAI_TOKEN_URL``.

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response.
            AuthenticationError: Any other non-200 response, or a response
                without ``access_token`` and ``expires_in``.
        """
        step = "Token exchange with OpenAI"
        requested_at = datetime.now(timezone.utc)
        body = await self._post_json(
            step,
            OPENAI_TOKEN_URL,
            json_body={
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "subject_token_type": JWT_TOKEN_TYPE,
                "subject_token": proof,
                "identity_provider_id": secret.identity_provider_id,
                "service_account_id": secret.service_account_id,
            },
        )
        token = _parse_response(OAuthTokenResponse, body, step)
        return token.minted_token(requested_at)


class OpenRouterTokenExchange(_HttpTokenExchange):
    """Exchange adapter for OpenRouter's RFC 8693 token exchange endpoint."""

    @capture_async(name="openrouter_exchange")
    async def exchange(self, proof: str, secret: OpenRouterWifSecret) -> MintedToken:
        """POST the STS web identity token to ``OPENROUTER_TOKEN_URL`` as a form.

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response.
            AuthenticationError: Any other non-200 response, or a response
                without ``access_token`` and ``expires_in``.
        """
        step = "Token exchange with OpenRouter"
        requested_at = datetime.now(timezone.utc)
        body = await self._post_json(
            step,
            OPENROUTER_TOKEN_URL,
            data={
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "subject_token_type": JWT_TOKEN_TYPE,
                "subject_token": proof,
                "federation_policy_id": secret.federation_policy_id,
            },
        )
        token = _parse_response(OAuthTokenResponse, body, step)
        return token.minted_token(requested_at)


class DoublewordTokenResponse(BaseModel):
    """The fields of a Doubleword token response that minting uses.

    Doubleword documents only ``access_token``, a JWT (``at+jwt``). When the
    response carries no ``expires_in``, the expiry is the token's own ``exp``
    claim.
    """

    model_config = ConfigDict(extra="ignore")

    access_token: str = Field(min_length=1)
    expires_in: Optional[int] = Field(default=None, gt=0)

    def minted_token(self, requested_at: datetime) -> Optional[MintedToken]:
        """The token and its expiry; None when the response gives no expiry."""
        if self.expires_in is not None:
            expires_at = requested_at + timedelta(seconds=self.expires_in)
            return MintedToken(token=self.access_token, expires_at=expires_at)
        exp = (_unverified_claims(self.access_token) or {}).get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return None
        try:
            expires_at = datetime.fromtimestamp(exp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return MintedToken(token=self.access_token, expires_at=expires_at)


class DoublewordTokenExchange(_HttpTokenExchange):
    """Exchange adapter for Doubleword's RFC 8693 token exchange endpoint."""

    @capture_async(name="doubleword_exchange")
    async def exchange(self, proof: str, secret: DoublewordWifSecret) -> MintedToken:
        """POST the STS web identity token to ``DOUBLEWORD_TOKEN_URL`` as a form.

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response.
            AuthenticationError: Any other non-200 response, or a response
                without ``access_token`` and an expiry.
        """
        step = "Token exchange with Doubleword"
        requested_at = datetime.now(timezone.utc)
        body = await self._post_json(
            step,
            DOUBLEWORD_TOKEN_URL,
            data={
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "subject_token_type": JWT_TOKEN_TYPE,
                "subject_token": proof,
                "organization_id": secret.organization_id,
                "scope": " ".join(secret.scopes),
            },
        )
        minted = _parse_response(DoublewordTokenResponse, body, step).minted_token(
            requested_at
        )
        if minted is None:
            logger.error(f"{step} returned a token without an expiry")
            raise AuthenticationError(f"{step} returned a malformed response")
        return minted


class AzureTokenExchange(_HttpTokenExchange):
    """Exchange adapter for Microsoft Entra's client credentials grant.

    The STS web identity token is the client assertion; Entra accepts it
    through a federated identity credential on the secret's ``client_id``.
    """

    @capture_async(name="azure_exchange")
    async def exchange(self, proof: str, secret: AzureWifSecret) -> MintedToken:
        """POST the STS web identity token to the tenant's token endpoint.

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response.
            AuthenticationError: Any other non-200 response, or a response
                without ``access_token`` and ``expires_in``.
        """
        step = "Token request to Microsoft Entra"
        requested_at = datetime.now(timezone.utc)
        body = await self._post_json(
            step,
            AZURE_TOKEN_URL.format(tenant_id=secret.tenant_id),
            data={
                "grant_type": CLIENT_CREDENTIALS_GRANT_TYPE,
                "client_id": secret.client_id,
                "client_assertion_type": JWT_BEARER_CLIENT_ASSERTION_TYPE,
                "client_assertion": proof,
                "scope": secret.scope,
            },
        )
        token = _parse_response(OAuthTokenResponse, body, step)
        return token.minted_token(requested_at)


class GcpTokenExchange(_HttpTokenExchange):
    """Exchange adapter for Google workload identity federation.

    Two calls: Google STS trades the STS web identity token (RFC 8693 token
    exchange, the JWT as an OIDC subject token) for a federated token scoped
    to the IAM Credentials API, which then issues an access token for the
    secret's service account.
    """

    timeout = _GCP_HOP_TIMEOUT

    @capture_async(name="gcp_exchange")
    async def exchange(self, proof: str, secret: GcpWifSecret) -> MintedToken:
        """Obtain an access token for ``secret.service_account``.

        Args:
            proof: The STS web identity token issued for ``secret.audience``
            secret: The ``gcp_wif`` secret

        Raises:
            UpstreamServiceError: Transport failure, or an HTTP 5xx or 429
                response, from either call.
            AuthenticationError: Google STS or IAM Credentials refused, or a
                response was malformed.
        """
        exchange = "Google STS exchange"
        impersonation = "Google service-account impersonation"
        try:
            federated = await self._post_json(
                exchange,
                GOOGLE_STS_TOKEN_URL,
                data={
                    "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                    "audience": secret.audience,
                    "scope": GOOGLE_IAM_SCOPE,
                    "requested_token_type": GOOGLE_ACCESS_TOKEN_TYPE,
                    "subject_token_type": JWT_TOKEN_TYPE,
                    "subject_token": proof,
                },
            )
            federated_token = _parse_response(OAuthTokenResponse, federated, exchange)
            access = await self._post_json(
                impersonation,
                GOOGLE_IAM_CREDENTIALS_URL.format(
                    service_account=urllib.parse.quote(secret.service_account, safe="@")
                ),
                headers={"Authorization": f"Bearer {federated_token.access_token}"},
                json_body={
                    "scope": secret.scopes,
                    "lifetime": f"{secret.token_lifetime_seconds}s",
                },
            )
            token = _parse_response(GoogleAccessTokenResponse, access, impersonation)
        except (AuthenticationError, UpstreamServiceError) as e:
            # The step names reach the client in the message, so the service
            # account is named only here.
            logger.error(
                f"GCP exchange for {secret.service_account} failed: {e.message}"
            )
            raise
        return token.minted_token()


class _TokenExchange[S: MintSecretBase](Protocol):
    """The shape every exchange adapter exposes, for its own secret type."""

    async def exchange(self, proof: str, secret: S) -> MintedToken: ...

    async def aclose(self) -> None: ...


@dataclass(frozen=True)
class _MintRoute[S: MintSecretBase]:
    """How one secret type is minted.

    Attributes:
        prove: Prove the federation identity for the secret, in the form its
            provider verifies
        adapter: Exchange that proof for the provider's token
    """

    prove: Callable[[FederationIdentity, S], Awaitable[str]]
    adapter: _TokenExchange[S]


class TokenMintService:
    """Mint an upstream token for a secret that describes how to obtain one.

    A new provider needs a ``MintSecretBase`` subclass, an adapter with the
    ``exchange(proof, secret)`` shape, and one entry in ``_routes``.
    """

    def __init__(
        self,
        sts: Optional[StsFederationService] = None,
        anthropic: Optional[AnthropicTokenExchange] = None,
        gcp: Optional[GcpTokenExchange] = None,
        openai: Optional[OpenAiTokenExchange] = None,
        openrouter: Optional[OpenRouterTokenExchange] = None,
        doubleword: Optional[DoublewordTokenExchange] = None,
        azure: Optional[AzureTokenExchange] = None,
        federation_config: Optional[FederationConfig] = None,
        boto_session: Optional[AioSession] = None,
    ) -> None:
        self.federation_config = federation_config or config.federation
        self.sts = sts or StsFederationService(
            boto_session=boto_session, federation_config=self.federation_config
        )
        self.anthropic = anthropic or AnthropicTokenExchange()
        self.gcp = gcp or GcpTokenExchange()
        self.openai = openai or OpenAiTokenExchange()
        self.openrouter = openrouter or OpenRouterTokenExchange()
        self.doubleword = doubleword or DoublewordTokenExchange()
        self.azure = azure or AzureTokenExchange()
        # Each route is typed for its own secret class, which the dict cannot
        # express; mint() looks a route up by the secret's exact type.
        self._routes: dict[type[MintSecretBase], _MintRoute[Any]] = {
            AnthropicWifSecret: _MintRoute(self._web_identity_proof, self.anthropic),
            OpenAiWifSecret: _MintRoute(self._openai_identity_proof, self.openai),
            OpenRouterWifSecret: _MintRoute(
                self._openrouter_identity_proof, self.openrouter
            ),
            GcpWifSecret: _MintRoute(self._web_identity_proof, self.gcp),
            DoublewordWifSecret: _MintRoute(self._web_identity_proof, self.doubleword),
            AzureWifSecret: _MintRoute(self._web_identity_proof, self.azure),
        }

    async def aclose(self) -> None:
        """Release every adapter's resources."""
        for route in self._routes.values():
            await route.adapter.aclose()

    async def _web_identity_proof(
        self,
        identity: FederationIdentity,
        secret: AnthropicWifSecret
        | GcpWifSecret
        | DoublewordWifSecret
        | AzureWifSecret,
    ) -> str:
        return (await self.sts.web_identity_token(identity, secret.audience)).token

    async def _openai_identity_proof(
        self, identity: FederationIdentity, secret: OpenAiWifSecret
    ) -> str:
        token = await self.sts.web_identity_token(
            identity,
            secret.audience,
            OPENAI_IDENTITY_TOKEN_SIGNING_ALGORITHM,
            OPENAI_IDENTITY_TOKEN_SECONDS,
        )
        return token.token

    async def _openrouter_identity_proof(
        self, identity: FederationIdentity, secret: OpenRouterWifSecret
    ) -> str:
        token = await self.sts.web_identity_token(
            identity,
            secret.audience,
            OPENROUTER_IDENTITY_TOKEN_SIGNING_ALGORITHM,
            OPENROUTER_IDENTITY_TOKEN_SECONDS,
        )
        return token.token

    @capture_async()
    async def mint(
        self,
        credentials: AwsCredentials,
        principal: PrincipalInfo,
        secret: MintSecretBase,
    ) -> MintedToken:
        """Validate the roles, prove the caller's identity, and exchange.

        Raises:
            AuthenticationError: Federation or identity role not allowed, no
                route for the secret type, STS refused, or the exchange failed.
            CredentialsError: Caller credentials expired, not an assumed role,
                or its role name is not a valid session name.
            UpstreamServiceError: STS or the provider was unavailable, or
                minting exceeded ``MINT_DEADLINE_SECONDS``.
        """
        validate_federation_role_arn(
            secret.federation_role_arn,
            self.federation_config.allowed_account_ids,
            self.federation_config.role_path_prefix,
        )
        if secret.identity_role_arn is not None:
            validate_federation_role_arn(
                secret.identity_role_arn,
                self.federation_config.allowed_account_ids,
                self.federation_config.role_path_prefix,
                field="identity_role_arn",
            )
        route = self._routes.get(type(secret))
        if route is None:
            raise AuthenticationError(
                f"No token exchange for secret type {type(secret).__name__}"
            )
        try:
            async with asyncio.timeout(MINT_DEADLINE_SECONDS):
                identity = await self.sts.assume_federation_role(
                    credentials, principal, secret.federation_role_arn
                )
                if secret.identity_role_arn is not None:
                    identity = await self.sts.assume_identity_role(
                        identity, secret.identity_role_arn
                    )
                proof = await route.prove(identity, secret)
                minted = await route.adapter.exchange(proof, secret)
        except TimeoutError as e:
            logger.error(f"Token minting exceeded {MINT_DEADLINE_SECONDS} s")
            raise UpstreamServiceError("Token minting timed out") from e
        _log_mint(secret, identity, identity_token_id(proof))
        return minted


def _log_mint(
    secret: MintSecretBase, identity: FederationIdentity, token_id: Optional[str]
) -> None:
    """One line per mint pairing the identity token's ``jti`` with its caller.

    A provider's report quotes the ``jti``; this line names the caller and the
    time, and the caller's requests in the token's lifetime are found through
    the per-request logs. The token itself is never logged.
    """
    fields = {
        "identity_token_id": token_id,
        "federation_role_arn": identity.role_arn,
        "identity_role_arn": identity.identity_role_arn,
        "user": identity.user,
        "principal": identity.principal,
        "session": identity.session,
        "project": identity.project,
    }
    logger.info(
        f"Minted {type(secret).__name__} token: jti={token_id or '-'} "
        f"role={identity.role_arn} "
        f"identity_role={identity.identity_role_arn or '-'} user={identity.user} "
        f"principal={identity.principal} session={identity.session} "
        f"project={identity.project}",
        extra=fields,
    )
