# alpha-deploy-lib

Shared Ansible roles and CloudFormation templates the apps deploy with. Apps pull the
`master` branch through `ansible/deploy/requirements.yml` (no version pin), so a merge
here reaches every app at its next deploy.

## The environment's hosted zones

`scripts/deploy-ansible.sh` gives every deploy `PublicHostedZoneName` / `PublicHostedZoneId` (and the private
pair): the zone whose name contains `deployer.hostedZoneFilter` (default `alpha-prosoft`). `select_hosted_zone`
picks exactly one: a zone below another matching zone is never chosen (a child zone of the environment's domain
once matched too, and deployments went to the wrong zone), of several parents the one named `<environment>.…`,
and the deploy stops naming the candidates when it still cannot tell. No private zone gives `NoZone`, no public
zone stops the deploy. Never create a zone under the environment's domain for a test.

```shell
./scripts/hosted-zone-test.sh    # the selection on sample zone lists; needs bash and jq, no AWS
```

## web-app

S3 + CloudFront site. Stacks, in order: `DNS` (`files/hosts.yaml`, the app's region),
`GLOBAL` (`files/cert.yaml`, us-east-1), optional `API` (`files/api.yaml`), `WEB`
(`files/web.yml`). The `DNS` and `GLOBAL` stacks exist only when the app passes
`AliasDomainName`.

### Alias domain

| Param | Default | Effect |
| --- | --- | --- |
| `AliasDomainName` | | Hosted zone for the domain, certificate, CloudFront alias |
| `AliasDomainMX` | | MX records on the alias root (e.g. Google Workspace) |
| `AliasDomainName2..9` | | Further zones and CloudFront aliases; no email |
| `AliasEmail` | `"true"` | `"false"`: no SES identity and none of the email records |
| `AliasDmarc` | `""` | `""`: `v=DMARC1; p=none;`. Any other text: that policy. `"false"`: no DMARC record |

### Alias email

With `AliasDomainName` set and `AliasEmail` not `"false"`, the `DNS` stack registers the
alias as an SES sending identity in the app's region (`Region`), the region the services
send from. Records created in the alias zone:

| Name | Type | Value |
| --- | --- | --- |
| `<token1..3>._domainkey.<alias>` | CNAME | `<token1..3>.dkim.amazonses.com` (Easy DKIM, RSA 2048) |
| `mail.<alias>` | MX | `10 feedback-smtp.<region>.amazonses.com` |
| `mail.<alias>` | TXT | `"v=spf1 include:amazonses.com ~all"` |
| `_dmarc.<alias>` | TXT | `"v=DMARC1; p=none;"` or `AliasDmarc` |

`mail.<alias>` is the custom MAIL FROM domain (`BehaviorOnMxFailure: USE_DEFAULT_VALUE`,
so mail still leaves through `amazonses.com` while it is unverified). The SPF and MX of
the alias root are not touched.

When the app also passes `EmailAliasDomain` (see cognito-user-pool) and the base's function
`<ENV>-alpha-base-ses-policy-setup` exists (`SESPolicyFunctionName` names another one), the
stack attaches `CognitoSendingPolicy` to the identity through that function, the same policy
alpha-base attaches to the environment's identity: `cognito-idp.amazonaws.com` may
`ses:SendEmail` / `ses:SendRawEmail` from it for this account. Without the function nothing
is attached and the user pool keeps its sender.

Stack outputs, merged into `params` after the `DNS` stack: `AliasEmailIdentityArn`,
`AliasEmailDomain`, `AliasEmailMailFromDomain`.

The stack does not wait for verification: with a zone that is not delegated at the
registrar it still succeeds and the identity stays `PENDING` until the zone resolves.
Senders must check the identity (`sesv2 GetEmailIdentity`) before using it.

Before the first deploy of an app that already has an alias:

- An SES identity for the alias that was created by hand in the same account and region
  makes the stack update fail (`AlreadyExists`). Delete it first, import it into the
  stack, or pass `AliasEmail: "false"`.
- A `_dmarc.<alias>` record that was added to the zone by hand makes the update fail.
  Delete it first (pass its text as `AliasDmarc`), or pass `AliasDmarc: "false"` to keep it.
  The same holds for hand-made `mail.<alias>` MX/TXT records.

## cognito-user-pool

One user pool per app (`pool_name`). Who its emails (codes, invitations) are from:

| Param | Default | Effect |
| --- | --- | --- |
| `EmailIdentityArn` | | SES identity the pool sends through (`DEVELOPER`); without it `COGNITO_DEFAULT` |
| `EmailFromAddress` | `no-reply@<PublicHostedZoneName>` | The From address at that identity |
| `EmailFromName` | | Display name: `From: Name <address>` (plain ASCII) |
| `EmailReplyToAddress` | | Reply-To |
| `EmailAliasDomain` | | Opt-in: send from the app's alias domain once it is ready |
| `EmailAliasLocalPart` | `no-reply` | The From address at the alias: `<local part>@<alias>` |

With `EmailAliasDomain` the role asks SES at every deploy, before the pool stack, whether the
alias can be used: the identity is verified for sending with DKIM `SUCCESS`, it carries
`CognitoSendingPolicy` (web-app attaches it), and SES of the account is out of the sandbox (a
pool cannot send through a sandboxed account: "Unable to send email due to SES message
limits"). Only then the pool gets `EmailIdentityArn` of the alias and
`From: <local part>@<alias>`. Otherwise, also when SES cannot be asked, the pool is deployed
exactly as without the alias (`EmailIdentityArn` / `EmailFromAddress` as passed, else
`COGNITO_DEFAULT`) and the deploy prints
`alias <domain> is not ready for sending yet (<why>); the user pool keeps <sender>. It switches on a later deploy.`
The alias never fails a deploy.

The lookup does not depend on the order of the roles, but the identity and its policy are
made by web-app, which apps run after this role: the first deploy with an alias keeps the
old sender, the next deploy after the domain is verified switches. An app opts in with

```yaml
- set_fact:
    params: '{{ params | combine({"EmailAliasDomain": params["AliasDomainName"]}) }}'
  when: '"AliasDomainName" in params'
```

before both roles. Apps that do not pass `EmailAliasDomain` are deployed as before.
