"""Tests for parsing typed Secrets Manager secrets."""

import json
import logging

import pytest

from portunus.exceptions import AuthenticationError
from portunus.models import (
    AZURE_COGNITIVE_SERVICES_SCOPE,
    AZURE_TOKEN_EXCHANGE_AUDIENCE,
    DOUBLEWORD_API_AUDIENCE,
    GCP_CLOUD_PLATFORM_SCOPE,
    OPENAI_API_AUDIENCE,
    OPENROUTER_API_AUDIENCE,
    AnthropicWifSecret,
    AzureWifSecret,
    DoublewordWifSecret,
    GcpWifSecret,
    MintSecretBase,
    OpenAiWifSecret,
    OpenRouterWifSecret,
    SecretsManagerAuthPayload,
)
from portunus.services.secret_validation_service import (
    SecretValidationService,
    parse_secret,
)

ROLE_ARN = "arn:aws:iam::123456789012:role/portunus-fed/projects/example/example-grant@projects.example"  # noqa: E501
IDENTITY_ROLE_ARN = "arn:aws:iam::123456789012:role/portunus-fed/identity/example"
WIF_SECRET = {
    "type": "anthropic_wif",
    "host": "api.example.com",
    "federation_role_arn": ROLE_ARN,
    "federation_rule_id": "fr_example",
    "organization_id": "org_example",
    "service_account_id": "sa_example",
    "workspace_id": "ws_example",
}
OPENAI_SECRET = {
    "type": "openai_wif",
    "host": "api.openai.com",
    "federation_role_arn": ROLE_ARN,
    "identity_provider_id": "idp_example",
    "service_account_id": "svc_acct_example",
}
OPENROUTER_SECRET = {
    "type": "openrouter_wif",
    "host": "openrouter.ai",
    "federation_role_arn": ROLE_ARN,
    "federation_policy_id": "fedpol_example",
}
GCP_SECRET = {
    "type": "gcp_wif",
    "host": "aiplatform.googleapis.com",
    "federation_role_arn": ROLE_ARN,
    "audience": (
        "//iam.googleapis.com/projects/123456789/locations/global/"
        "workloadIdentityPools/example-pool/providers/example-provider"
    ),
    "service_account": "example-sa@example-project.iam.gserviceaccount.com",
}
DOUBLEWORD_SECRET = {
    "type": "doubleword_wif",
    "host": "api.doubleword.ai",
    "federation_role_arn": ROLE_ARN,
    "organization_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
}
AZURE_SECRET = {
    "type": "azure_wif",
    "host": "example.openai.azure.com",
    "federation_role_arn": ROLE_ARN,
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "client_id": "22222222-2222-4222-8222-222222222222",
}


class TestParseSecret:
    def test_plaintext_is_the_api_key(self):
        secret = parse_secret("sk-plaintext")

        assert isinstance(secret, SecretsManagerAuthPayload)
        assert secret.api_key == "sk-plaintext"
        assert secret.host is None

    def test_legacy_json_without_type(self):
        raw = json.dumps({"secret": "sk-legacy", "host": "api.example.com"})

        secret = parse_secret(raw)

        assert isinstance(secret, SecretsManagerAuthPayload)
        assert secret.api_key == "sk-legacy"
        assert secret.host == "api.example.com"

    @pytest.mark.parametrize(
        "raw", ['{"apiKey": "sk", "other": 1}', '["sk"]', '"sk"', "42"]
    )
    def test_unrecognised_json_without_type_is_used_verbatim(self, raw: str):
        secret = parse_secret(raw)

        assert isinstance(secret, SecretsManagerAuthPayload)
        assert secret.api_key == raw

    def test_json_with_api_key_field_and_no_type(self):
        secret = parse_secret(json.dumps({"api_key": "sk-by-name"}))

        assert isinstance(secret, SecretsManagerAuthPayload)
        assert secret.api_key == "sk-by-name"
        assert secret.host is None

    @pytest.mark.parametrize(
        "data",
        [
            {k: v for k, v in WIF_SECRET.items() if k != "type"},
            {"federation_role_arn": ROLE_ARN},
            {"federation_role_arn": ROLE_ARN, "secret": "sk-also-present"},
        ],
    )
    def test_typeless_secret_naming_a_federation_role_is_rejected(
        self, data: dict, caplog
    ):
        caplog.set_level(logging.INFO, logger="api.access")

        with pytest.raises(
            AuthenticationError, match="federation role but has no type"
        ):
            parse_secret(json.dumps(data))

        assert ROLE_ARN not in caplog.text
        assert "sk-also-present" not in caplog.text

    def test_explicit_static_type(self):
        secret = parse_secret('{"type": "static", "secret": "sk-typed"}')

        assert isinstance(secret, SecretsManagerAuthPayload)
        assert secret.api_key == "sk-typed"

    def test_typed_secret_with_invalid_fields_is_not_used_as_a_key(self):
        with pytest.raises(AuthenticationError):
            parse_secret('{"type": "static"}')

    def test_anthropic_wif_secret(self):
        secret = parse_secret(json.dumps(WIF_SECRET))

        assert isinstance(secret, AnthropicWifSecret)
        assert secret.host == "api.example.com"
        assert secret.federation_role_arn == ROLE_ARN
        assert secret.federation_rule_id == "fr_example"
        assert secret.organization_id == "org_example"
        assert secret.service_account_id == "sa_example"
        assert secret.workspace_id == "ws_example"
        assert secret.audience == "https://api.anthropic.com"

    def test_anthropic_wif_secret_without_workspace_id(self):
        data = {k: v for k, v in WIF_SECRET.items() if k != "workspace_id"}

        secret = parse_secret(json.dumps(data))

        assert isinstance(secret, AnthropicWifSecret)
        assert secret.workspace_id is None

    def test_anthropic_wif_audience_override(self):
        raw = json.dumps({**WIF_SECRET, "audience": "https://api.example.com"})

        secret = parse_secret(raw)

        assert isinstance(secret, AnthropicWifSecret)
        assert secret.audience == "https://api.example.com"

    @pytest.mark.parametrize(
        "extra",
        [
            {"token_duration_seconds": 600},
            {"unknown": 1},
        ],
    )
    def test_anthropic_wif_rejects_unknown_fields(self, extra: dict):
        with pytest.raises(AuthenticationError, match="invalid fields"):
            parse_secret(json.dumps({**WIF_SECRET, **extra}))

    @pytest.mark.parametrize(
        "changes",
        [
            {"workspace_id": ""},
            {"host": None},
            {"host": ""},
            {"federation_role_arn": None},
            {"organization_id": ""},
            {"audience": ""},
        ],
    )
    def test_anthropic_wif_missing_or_invalid_fields_raise(self, changes: dict):
        data = {k: v for k, v in {**WIF_SECRET, **changes}.items() if v is not None}

        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps(data))

    def test_openai_wif_secret(self):
        secret = parse_secret(json.dumps(OPENAI_SECRET))

        assert isinstance(secret, OpenAiWifSecret)
        assert secret.host == "api.openai.com"
        assert secret.federation_role_arn == ROLE_ARN
        assert secret.identity_provider_id == "idp_example"
        assert secret.service_account_id == "svc_acct_example"
        assert secret.audience == OPENAI_API_AUDIENCE == "https://api.openai.com/v1"

    def test_openai_wif_audience_override(self):
        raw = json.dumps({**OPENAI_SECRET, "audience": "https://api.example.com"})

        secret = parse_secret(raw)

        assert isinstance(secret, OpenAiWifSecret)
        assert secret.audience == "https://api.example.com"

    @pytest.mark.parametrize(
        "extra",
        [
            {"token_duration_seconds": 600},
            {"organization_id": "org_example"},
            {"unknown": 1},
        ],
    )
    def test_openai_wif_rejects_unknown_fields(self, extra: dict):
        with pytest.raises(AuthenticationError, match="invalid fields"):
            parse_secret(json.dumps({**OPENAI_SECRET, **extra}))

    @pytest.mark.parametrize(
        "changes",
        [
            {"identity_provider_id": None},
            {"identity_provider_id": ""},
            {"identity_provider_id": "idp example"},
            {"identity_provider_id": "idp/example"},
            {"identity_provider_id": "idp_exampl\u00e9"},
            {"service_account_id": None},
            {"service_account_id": ""},
            {"service_account_id": "svc_acct_example\n"},
            {"host": None},
            {"host": ""},
            {"federation_role_arn": None},
            {"audience": ""},
        ],
    )
    def test_openai_wif_missing_or_invalid_fields_raise(self, changes: dict):
        data = {k: v for k, v in {**OPENAI_SECRET, **changes}.items() if v is not None}

        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps(data))

    def test_openrouter_wif_secret(self):
        secret = parse_secret(json.dumps(OPENROUTER_SECRET))

        assert isinstance(secret, OpenRouterWifSecret)
        assert secret.host == "openrouter.ai"
        assert secret.federation_role_arn == ROLE_ARN
        assert secret.federation_policy_id == "fedpol_example"
        assert secret.audience == OPENROUTER_API_AUDIENCE
        assert OPENROUTER_API_AUDIENCE == "https://openrouter.ai/api/v1"

    def test_openrouter_wif_audience_override(self):
        raw = json.dumps({**OPENROUTER_SECRET, "audience": "https://api.example.com"})

        secret = parse_secret(raw)

        assert isinstance(secret, OpenRouterWifSecret)
        assert secret.audience == "https://api.example.com"

    @pytest.mark.parametrize(
        "extra",
        [
            {"identity_provider_id": "idp_example"},
            {"scope": "inference"},
            {"unknown": 1},
        ],
    )
    def test_openrouter_wif_rejects_unknown_fields(self, extra: dict):
        with pytest.raises(AuthenticationError, match="invalid fields"):
            parse_secret(json.dumps({**OPENROUTER_SECRET, **extra}))

    @pytest.mark.parametrize(
        "changes",
        [
            {"federation_policy_id": None},
            {"federation_policy_id": ""},
            {"host": None},
            {"host": ""},
            {"federation_role_arn": None},
            {"audience": ""},
        ],
    )
    def test_openrouter_wif_missing_or_invalid_fields_raise(self, changes: dict):
        data = {
            k: v for k, v in {**OPENROUTER_SECRET, **changes}.items() if v is not None
        }

        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps(data))

    def test_doubleword_wif_secret(self):
        secret = parse_secret(json.dumps(DOUBLEWORD_SECRET))

        assert isinstance(secret, DoublewordWifSecret)
        assert secret.host == "api.doubleword.ai"
        assert secret.federation_role_arn == ROLE_ARN
        assert secret.organization_id == "7c9e6679-7425-40de-944b-e07fc1f90ae7"
        assert secret.scopes == ["inference", "models:read"]
        assert secret.audience == DOUBLEWORD_API_AUDIENCE

    def test_doubleword_wif_overrides(self):
        raw = json.dumps(
            {
                **DOUBLEWORD_SECRET,
                "scopes": ["inference", "batches"],
                "audience": "https://api.example.com",
            }
        )

        secret = parse_secret(raw)

        assert isinstance(secret, DoublewordWifSecret)
        assert secret.scopes == ["inference", "batches"]
        assert secret.audience == "https://api.example.com"

    @pytest.mark.parametrize(
        "extra",
        [{"federation_policy_id": "fedpol_example"}, {"scope": "inference"}],
    )
    def test_doubleword_wif_rejects_unknown_fields(self, extra: dict):
        with pytest.raises(AuthenticationError, match="invalid fields"):
            parse_secret(json.dumps({**DOUBLEWORD_SECRET, **extra}))

    @pytest.mark.parametrize(
        "changes",
        [
            {"organization_id": None},
            {"organization_id": ""},
            {"organization_id": "org_example"},
            {"organization_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7&scope=files"},
            {"scopes": []},
            {"scopes": "inference"},
            {"scopes": [""]},
            {"scopes": ["inference models:read"]},
            {"host": None},
            {"federation_role_arn": None},
            {"audience": ""},
        ],
    )
    def test_doubleword_wif_missing_or_invalid_fields_raise(self, changes: dict):
        data = {
            k: v for k, v in {**DOUBLEWORD_SECRET, **changes}.items() if v is not None
        }

        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps(data))

    def test_azure_wif_secret(self):
        secret = parse_secret(json.dumps(AZURE_SECRET))

        assert isinstance(secret, AzureWifSecret)
        assert secret.host == "example.openai.azure.com"
        assert secret.federation_role_arn == ROLE_ARN
        assert secret.tenant_id == "11111111-1111-4111-8111-111111111111"
        assert secret.client_id == "22222222-2222-4222-8222-222222222222"
        assert secret.scope == AZURE_COGNITIVE_SERVICES_SCOPE
        assert AZURE_COGNITIVE_SERVICES_SCOPE == (
            "https://cognitiveservices.azure.com/.default"
        )
        assert secret.audience == AZURE_TOKEN_EXCHANGE_AUDIENCE

    def test_azure_wif_overrides(self):
        raw = json.dumps(
            {
                **AZURE_SECRET,
                "scope": "https://ai.azure.com/.default",
                "audience": "api://example",
            }
        )

        secret = parse_secret(raw)

        assert isinstance(secret, AzureWifSecret)
        assert secret.scope == "https://ai.azure.com/.default"
        assert secret.audience == "api://example"

    @pytest.mark.parametrize(
        "extra", [{"client_secret": "example"}, {"scopes": ["a/.default"]}]
    )
    def test_azure_wif_rejects_unknown_fields(self, extra: dict):
        with pytest.raises(AuthenticationError, match="invalid fields"):
            parse_secret(json.dumps({**AZURE_SECRET, **extra}))

    @pytest.mark.parametrize(
        "changes",
        [
            {"tenant_id": None},
            # Entra also accepts a domain name; only the GUID is allowed in
            # the token URL.
            {"tenant_id": "example.onmicrosoft.com"},
            {"tenant_id": "common"},
            {"tenant_id": "11111111-1111-4111-8111-111111111111/../other"},
            {"client_id": None},
            {"client_id": "example-app"},
            {"scope": ""},
            {"scope": "https://cognitiveservices.azure.com"},
            {"scope": "https://cognitiveservices.azure.com/.default openid"},
            {"host": None},
            {"federation_role_arn": None},
            {"audience": ""},
        ],
    )
    def test_azure_wif_missing_or_invalid_fields_raise(self, changes: dict):
        data = {k: v for k, v in {**AZURE_SECRET, **changes}.items() if v is not None}

        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps(data))

    def test_gcp_wif_secret(self):
        secret = parse_secret(json.dumps(GCP_SECRET))

        assert isinstance(secret, GcpWifSecret)
        assert secret.host == "aiplatform.googleapis.com"
        assert secret.federation_role_arn == ROLE_ARN
        assert secret.audience == GCP_SECRET["audience"]
        assert secret.service_account == GCP_SECRET["service_account"]
        assert secret.scopes == [GCP_CLOUD_PLATFORM_SCOPE]
        assert secret.token_lifetime_seconds == 3600

    def test_gcp_wif_overrides(self):
        raw = json.dumps(
            {
                **GCP_SECRET,
                "scopes": ["https://www.googleapis.com/auth/generative-language"],
                "token_lifetime_seconds": 900,
            }
        )

        secret = parse_secret(raw)

        assert isinstance(secret, GcpWifSecret)
        assert secret.scopes == ["https://www.googleapis.com/auth/generative-language"]
        assert secret.token_lifetime_seconds == 900

    @pytest.mark.parametrize(
        "extra",
        [
            {"token_duration_seconds": 600},
            {"unknown": 1},
        ],
    )
    def test_gcp_wif_rejects_unknown_fields(self, extra: dict):
        with pytest.raises(AuthenticationError, match="invalid fields"):
            parse_secret(json.dumps({**GCP_SECRET, **extra}))

    @pytest.mark.parametrize(
        "changes",
        [
            {"audience": None},
            {"audience": ""},
            {"audience": "example-pool"},
            {"audience": "https://iam.googleapis.com/projects/1/locations/global"},
            {"service_account": None},
            {"service_account": ""},
            {"service_account": "not-an-email"},
            {"service_account": "sa@example.com/../other"},
            {"service_account": "sa@example.com:generateIdToken"},
            {"service_account": "sa@example.com?x"},
            {"service_account": "sa@example.com%3AgenerateIdToken"},
            {"service_account": "sa%40example.com"},
            {"host": ""},
            {"federation_role_arn": None},
            {"scopes": []},
            {"scopes": [""]},
            {"scopes": "https://www.googleapis.com/auth/cloud-platform"},
            {"token_lifetime_seconds": 30},
            {"token_lifetime_seconds": 599},
            {"token_lifetime_seconds": 7200},
        ],
    )
    def test_gcp_wif_missing_or_invalid_fields_raise(self, changes: dict):
        data = {k: v for k, v in {**GCP_SECRET, **changes}.items() if v is not None}

        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps(data))

    @pytest.mark.parametrize(
        "data",
        [
            WIF_SECRET,
            OPENAI_SECRET,
            OPENROUTER_SECRET,
            GCP_SECRET,
            DOUBLEWORD_SECRET,
            AZURE_SECRET,
        ],
    )
    def test_mint_secrets_take_an_optional_identity_role(self, data: dict):
        without = parse_secret(json.dumps(data))
        with_role = parse_secret(
            json.dumps({**data, "identity_role_arn": IDENTITY_ROLE_ARN})
        )

        assert isinstance(without, MintSecretBase)
        assert without.identity_role_arn is None
        assert isinstance(with_role, MintSecretBase)
        assert with_role.identity_role_arn == IDENTITY_ROLE_ARN
        with pytest.raises(AuthenticationError):
            parse_secret(json.dumps({**data, "identity_role_arn": ""}))

    def test_unknown_type_raises(self):
        with pytest.raises(AuthenticationError):
            parse_secret('{"type": "example_unknown", "host": "x"}')

    def test_validation_logs_omit_secret_contents(self, caplog):
        caplog.set_level(logging.INFO, logger="api.access")

        with pytest.raises(AuthenticationError):
            parse_secret('{"type": "static", "apiKey": "sk-live-typed"}')
        with pytest.raises(AuthenticationError):
            parse_secret('{"type": "other", "secret": "sk-live-unknown-type"}')
        parse_secret('{"apiKey": "sk-live-untyped"}')

        assert "static.secret: missing" in caplog.text
        for value in ("sk-live-typed", "sk-live-unknown-type", "sk-live-untyped"):
            assert value not in caplog.text


class TestValidateSecretForMintTypes:
    def setup_method(self):
        self.service = SecretValidationService()

    def test_matching_target_returns_mint_secret(self):
        secret = self.service.validate_secret(json.dumps(WIF_SECRET), "api.example.com")

        assert isinstance(secret, AnthropicWifSecret)

    def test_host_mismatch_is_rejected(self):
        with pytest.raises(AuthenticationError, match="not valid for target host"):
            self.service.validate_secret(json.dumps(WIF_SECRET), "api.other.example")

    def test_unknown_target_is_rejected(self):
        with pytest.raises(AuthenticationError, match="target host unknown"):
            self.service.validate_secret(json.dumps(WIF_SECRET), None)
