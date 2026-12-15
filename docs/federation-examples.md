# Federation grant walkthrough

A federation grant lets Portunus mint a short-lived lab token for a caller
instead of storing a lab API key. Each grant has two parts:

- **A federation role.** Portunus assumes this IAM role with the caller's
  credentials, and asks STS for a signed identity token (a JWT) that names the
  role.
- **A config secret.** This Secrets Manager secret names the role and the
  lab-side ids. It holds no key.

The lab trusts our AWS account's token issuer and maps the role to one of its
own identities. The [README](../README.md#secret-formats) covers what Portunus
does on each request. This page sets up one grant for each lab.

The examples use these values:

| | |
|---|---|
| AWS account | `123456789012` |
| Federation role | `arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team` |
| Caller roles | `arn:aws:iam::123456789012:role/example-caller-*` |
| Token issuer | `https://<uuid>.tokens.sts.global.api.aws` |
| Proxies | `<lab>.proxy.example.org` |

Portunus runs with `FEDERATION_ALLOWED_ACCOUNT_IDS=123456789012`,
`FEDERATION_STS_ENDPOINT_URL=https://sts.<region>.amazonaws.com`, and defaults
for everything else. That URL resolves to the STS VPC endpoint when the
endpoint has private DNS enabled. Otherwise use the endpoint's own DNS name,
`https://vpce-<id>.sts.<region>.vpce.amazonaws.com`.

## Once per account

1. **Enable outbound web identity federation** under IAM → Account settings.
   The page then shows the account's token issuer URL. Every lab registers
   this URL.
2. **Let callers assume federation roles.** Attach this statement to each
   caller role:

   ```json
   {
     "Effect": "Allow",
     "Action": ["sts:AssumeRole", "sts:TagSession"],
     "Resource": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/*",
     "Condition": {
       "ForAllValues:StringEquals": {"aws:TagKeys": ["user"]}
     }
   }
   ```

## The federation role

One template serves every lab. Only `ProviderAudience` changes:

| Lab | `ProviderAudience` |
|---|---|
| Anthropic | `https://api.anthropic.com` |
| OpenAI | `https://api.openai.com/v1` |
| OpenRouter | `https://openrouter.ai/api/v1` |
| Google Cloud | The pool provider's resource name, `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>` |
| Doubleword | `https://api.doubleword.ai/v1` |
| Azure | `api://AzureADTokenExchange` |

The template's three policies do the following:

- **Trust policy:** only the caller roles can assume the role, and only through
  the STS VPC endpoint, so only Portunus can mint. `sts:TagSession` permits
  transitive session tags inherited from the caller's credentials, including
  EKS Pod Identity tags. Explicit session tags are limited to `user`, so callers
  cannot overwrite the role's other tags.
- **Inline policy:** the role can request identity tokens for its one audience.
  Portunus sends no identity-token request tags, so
  `sts:TagGetWebIdentityToken` is not needed.
- **Permissions boundary:** the role can never do anything else.

The proxy payload's session policy must also permit `sts:TagSession` on the
federation role. Portunus does not send explicit `Tags` when assuming it, but
AWS still carries inherited transitive tags through the role chain. Inherited
tags are applied after the trust policy is evaluated; `aws:TagKeys` restricts
explicitly requested tags. See [EKS Pod Identity session tags](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-abac.html)
and [IAM session tags](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html).

The deployer also needs IAM permissions on the bare name
`role/portunus-fed-*`, not just the path `role/portunus-fed/*`. IAM checks
calls on a role that doesn't exist yet against the name alone.

<details><summary>CloudFormation template</summary>

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: Portunus federation role for one grant.

Parameters:
  RoleName:
    Type: String
    Default: portunus-fed-example-grant@teams.example-team
  CallerRoleArnPattern:
    Type: String
    Default: arn:aws:iam::123456789012:role/example-caller-*
  StsVpcEndpointId:
    Type: String
    Default: vpce-0123456789abcdef0
  ProviderAudience:
    Type: String
    Default: https://api.anthropic.com

Resources:
  FederationRoleBoundary:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      Path: /portunus-fed/
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Action: sts:GetWebIdentityToken
            Resource: '*'

  FederationRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref RoleName
      Path: /portunus-fed/teams/example-team/
      MaxSessionDuration: 3600
      PermissionsBoundary: !Ref FederationRoleBoundary
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub 'arn:aws:iam::${AWS::AccountId}:root'
            Action:
              - sts:AssumeRole
              - sts:TagSession
            Condition:
              ArnLike:
                'aws:PrincipalArn': !Ref CallerRoleArnPattern
              StringEquals:
                'aws:SourceVpce': !Ref StsVpcEndpointId
              'ForAllValues:StringEquals':
                'aws:TagKeys': [user]
      Policies:
        - PolicyName: IssueIdentityToken
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: sts:GetWebIdentityToken
                Resource: '*'
                Condition:
                  'ForAllValues:StringEquals':
                    'sts:IdentityTokenAudience':
                      - !Ref ProviderAudience

Outputs:
  FederationRoleArn:
    Value: !GetAtt FederationRole.Arn
```

</details>

## Optional: identity role

The JWT names the role that requests it. By default that is the federation
role, so the token's `sub` is the federation role's ARN, path included, and
its `principal_tags` claim carries the federation role's tags. If those encode
your access control, give the grant an identity role and add it to the config
secret:

```json
"identity_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/portunus-id-example"
```

Portunus assumes the identity role from the federation role session and
requests the JWT as the identity role. The identity role must also be in an
allowed account and under `/portunus-fed/`. Its name doesn't start with
`portunus-fed-`, so the deployer's bare-name permissions (above) must also
cover `role/portunus-id-*`. The template changes like this:

- **Identity role trust policy:** only the federation role can assume it. It
  leaves out `sts:TagSession`, so a caller whose credentials carry inherited
  transitive session tags, such as EKS Pod Identity tags, is refused here
  rather than having those tags reach the lab.
- **Identity role inline policy and boundary:** the `IssueIdentityToken`
  policy and the `sts:GetWebIdentityToken` boundary move here from the
  federation role.
- **Federation role inline policy and boundary:** these now allow only
  `sts:AssumeRole` on the identity role.

Tag the identity role only with what the lab may see. Register its ARN with
the lab wherever the sections below use the federation role's ARN. For Google,
the binding's subject becomes `portunus-id-example`. Give each
federation role its own identity role so each grant keeps its own lab-side
identity.

<details><summary>CloudFormation changes</summary>

In the template above, replace the statement in `FederationRoleBoundary` and
in the federation role's inline policy with this one:

```yaml
- Effect: Allow
  Action: sts:AssumeRole
  Resource: !Sub 'arn:aws:iam::${AWS::AccountId}:role/portunus-fed/${IdentityRoleName}'
```

Then add:

```yaml
Parameters:
  IdentityRoleName:
    Type: String
    Default: portunus-id-example

Resources:
  IdentityRoleBoundary:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      Path: /portunus-fed/
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Action: sts:GetWebIdentityToken
            Resource: '*'

  IdentityRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref IdentityRoleName
      Path: /portunus-fed/
      MaxSessionDuration: 3600
      PermissionsBoundary: !Ref IdentityRoleBoundary
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !GetAtt FederationRole.Arn
            Action: sts:AssumeRole
      Policies:
        - PolicyName: IssueIdentityToken
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: sts:GetWebIdentityToken
                Resource: '*'
                Condition:
                  'ForAllValues:StringEquals':
                    'sts:IdentityTokenAudience':
                      - !Ref ProviderAudience
```

The federation role's policy names the identity role by ARN rather than
`!GetAtt`, which would make the two roles depend on each other.

</details>

## Calling a grant

The payload and request steps are the same for every lab. First encode a
payload with the caller's credentials:

```bash
PAYLOAD=$(portunus encode-credentials <config secret ARN>)
```

If the caller role has an IAM path, pass it with `--caller-role-arn`. The CLI
otherwise rebuilds the role ARN from the session ARN, which carries no path.

Then send it through the lab's proxy wherever the lab expects its API key.
Each lab section below shows a request.

## Anthropic

**Register.** In the Claude Console, go to Settings → Workload identity →
Connect workload → AWS. The wizard creates an issuer, a service account in a
workspace, and a federation rule. Set the rule up like this:

- Subject prefix: the role ARN. It matches exactly unless it ends in `*`.
- Audience: `https://api.anthropic.com`
- Condition: `claims["https://sts.amazonaws.com/"]["aws_account"] == "123456789012"`

Tokens last up to 30 minutes, capped at twice the JWT's remaining life.

<details><summary>Config secret</summary>

```json
{
  "type": "anthropic_wif",
  "host": "api.anthropic.com",
  "federation_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team",
  "federation_rule_id": "fdrl_01J8ZQ2M9K3N4P5R6S7T8V9W0X",
  "organization_id": "3f1c9d2e-7b4a-4c6d-9e8f-0a1b2c3d4e5f",
  "service_account_id": "svac_01J8ZQ2M9K3N4P5R6S7T8V9W0Y"
}
```

If the rule covers more than one workspace, add `"workspace_id": "wrkspc_…"`.

</details>

```bash
curl https://anthropic.proxy.example.org/v1/messages \
  -H "authorization: Bearer $PAYLOAD" -H "anthropic-version: 2023-06-01" \
  -H "content-type: application/json" \
  -d '{"model": "<model>", "max_tokens": 64, "messages": [{"role": "user", "content": "ping"}]}'
```

## OpenAI

**Register.** On platform.openai.com, go to Organization settings → Security →
Workload identity provider. Add a provider with:

- Issuer: the token issuer URL
- Audience: `https://api.openai.com/v1`

Under the provider, add a mapping from `sub` = the role ARN to a service
account. Exactly one enabled mapping must match.

Tokens last as long as the JWT does, 30 minutes.

<details><summary>Config secret</summary>

```json
{
  "type": "openai_wif",
  "host": "api.openai.com",
  "federation_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team",
  "identity_provider_id": "idp_0123456789abcdef",
  "service_account_id": "user-Ab12Cd34Ef56Gh78Ij90Kl"
}
```

</details>

```bash
curl https://openai.proxy.example.org/v1/responses \
  -H "authorization: Bearer $PAYLOAD" -H "content-type: application/json" \
  -d '{"model": "<model>", "input": "ping"}'
```

## OpenRouter

**Register.** This needs a Business or Enterprise plan. On openrouter.ai, go to
Settings → Workload identity:

- Add an issuer with the token issuer URL.
- Add a policy with subject = the role ARN, audience =
  `https://openrouter.ai/api/v1`, and a workspace API key to act as. Usage is
  billed to that key.

Tokens last up to 15 minutes.

<details><summary>Config secret</summary>

```json
{
  "type": "openrouter_wif",
  "host": "openrouter.ai",
  "federation_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team",
  "federation_policy_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7"
}
```

</details>

```bash
curl https://openrouter.proxy.example.org/api/v1/chat/completions \
  -H "authorization: Bearer $PAYLOAD" -H "content-type: application/json" \
  -d '{"model": "<model>", "messages": [{"role": "user", "content": "ping"}]}'
```

## Google Cloud

**Register.** Create a workload identity pool with an OIDC provider that trusts
the token issuer. Then let the mapped principal impersonate a service account
that can call the API (`roles/aiplatform.user` for Vertex AI). Set the
provider's allowed audience to its own resource name: Google's default uses an
`https://` form that won't match the JWT.

Bind each grant's subject to its own service account. A pool-wide
`principalSet` binding lets every federation role the pool admits impersonate
that service account, which is only appropriate when all grants should share
one service account. Roles for other labs cannot mint a token for the pool's
audience, because each role's policy pins its own audience.

Portunus exchanges the JWT at Google STS, then impersonates the service
account. Tokens last `token_lifetime_seconds`, between 600 and 3600 seconds.

<details><summary>gcloud</summary>

```bash
gcloud iam workload-identity-pools create example-pool --location=global

gcloud iam workload-identity-pools providers create-oidc example-oidc \
  --location=global --workload-identity-pool=example-pool \
  --issuer-uri="https://<uuid>.tokens.sts.global.api.aws" \
  --allowed-audiences="//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/example-pool/providers/example-oidc" \
  --attribute-mapping="google.subject=assertion.sub.extract('role/portunus-fed/{role}')" \
  --attribute-condition="assertion.sub.startsWith('arn:aws:iam::123456789012:role/portunus-fed/')"

gcloud iam service-accounts add-iam-policy-binding example-sa@example-project.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="principal://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/example-pool/subject/teams/example-team/portunus-fed-example-grant@teams.example-team"
```

`extract` makes the subject everything after `role/portunus-fed/` in the role
ARN. This keeps `google.subject` under Google's 127-character limit.

</details>

<details><summary>Config secret</summary>

```json
{
  "type": "gcp_wif",
  "host": "aiplatform.googleapis.com",
  "federation_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team",
  "audience": "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/example-pool/providers/example-oidc",
  "service_account": "example-sa@example-project.iam.gserviceaccount.com"
}
```

</details>

```bash
curl "https://vertex.proxy.example.org/v1/projects/example-project/locations/global/publishers/google/models/<model>:generateContent" \
  -H "authorization: Bearer $PAYLOAD" -H "content-type: application/json" \
  -d '{"contents": [{"role": "user", "parts": [{"text": "ping"}]}]}'
```

## Doubleword

**Register.** In the Doubleword Console, switch to the organization, go to
Auth → Workload Identity → Create policy, and choose the AWS preset:

- Issuer URL: the token issuer URL
- Audience: `https://api.doubleword.ai/v1`
- Subject pattern: the role ARN
- Allowed scopes: at least the scopes the secret requests (`inference` and
  `models:read` unless the secret sets `scopes`)

Copy the organization ID from the "Exchange a workload OIDC token" panel. The
secret names the organization, not the policy: Doubleword picks the policy
that matches the JWT.

Tokens last as long as the policy's max token TTL, 5 to 60 minutes (15 by
default). Disabling the policy also revokes the tokens it issued.

<details><summary>Config secret</summary>

```json
{
  "type": "doubleword_wif",
  "host": "api.doubleword.ai",
  "federation_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team",
  "organization_id": "9b2d7f4e-1c3a-4e5b-8d6f-0a9b8c7d6e5f"
}
```

To request other scopes, add `"scopes": ["inference", "batches", "files"]`.

</details>

```bash
curl https://doubleword.proxy.example.org/v1/chat/completions \
  -H "authorization: Bearer $PAYLOAD" -H "content-type: application/json" \
  -d '{"model": "<model>", "messages": [{"role": "user", "content": "ping"}]}'
```

## Azure

**Register.** Create an identity for the grant in the Entra tenant: a
user-assigned managed identity, or an app registration. Give it a federated
identity credential with:

- Issuer: the token issuer URL
- Subject: the role ARN
- Audience: `api://AzureADTokenExchange`

Then assign the identity a role that allows inference on the Azure resource,
such as `Cognitive Services OpenAI User` on an Azure OpenAI resource.

Entra matches issuer, subject and audience exactly, with no wildcards, and an
identity holds at most 20 federated credentials. A new credential takes a few
minutes to propagate. Until then requests fail with `AADSTS70021`.

Tokens last about an hour. Entra sets the lifetime.

<details><summary>az</summary>

```bash
az identity create --name example-grant --resource-group example-rg

az identity federated-credential create --name portunus-fed-example-grant \
  --identity-name example-grant --resource-group example-rg \
  --issuer "https://<uuid>.tokens.sts.global.api.aws" \
  --subject "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team" \
  --audiences api://AzureADTokenExchange

az role assignment create --role "Cognitive Services OpenAI User" \
  --assignee-object-id "$(az identity show --name example-grant --resource-group example-rg --query principalId -o tsv)" \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az cognitiveservices account show --name example --resource-group example-rg --query id -o tsv)"
```

The secret's `client_id` is the identity's `clientId`, and `tenant_id` its
`tenantId`. Both are in the output of `az identity show`.

</details>

<details><summary>Config secret</summary>

```json
{
  "type": "azure_wif",
  "host": "example.openai.azure.com",
  "federation_role_arn": "arn:aws:iam::123456789012:role/portunus-fed/teams/example-team/portunus-fed-example-grant@teams.example-team",
  "tenant_id": "4d8f2a1b-6c3e-4f5a-9b7d-1e2f3a4b5c6d",
  "client_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
}
```

The token is requested for `https://cognitiveservices.azure.com/.default`. Set
`"scope"` for a resource that expects another.

</details>

```bash
curl https://azure.proxy.example.org/openai/v1/chat/completions \
  -H "authorization: Bearer $PAYLOAD" -H "content-type: application/json" \
  -d '{"model": "<deployment>", "messages": [{"role": "user", "content": "ping"}]}'
```

## Reference

| | Anthropic | OpenAI | OpenRouter | Google Cloud | Doubleword | Azure |
|---|---|---|---|---|---|---|
| JWT | RS256, 900 s | ES384, 1800 s | RS256, 900 s | RS256, 900 s | RS256, 900 s | RS256, 900 s |
| Lab-side object | Federation rule | Provider + `sub` mapping | Issuer + policy | Pool provider + service account binding | Trust policy | Federated identity credential + role assignment |
| Token lifetime | ≤ 30 min | 30 min | ≤ 15 min | 10–60 min | 5–60 min | About 60 min |
