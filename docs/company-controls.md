# Company controls

Shield 0.3 adds identity, endpoint observations, policy history, time-limited resource access and signed CLI rollouts. Run a single console process per instance. Keep its SQLite database, configuration and signing trust anchors on a private, backed-up volume. Existing databases gain a history snapshot of the current revision on first startup. Revisions that predate that snapshot cannot be reconstructed.

## Company SSO and MFA

Place an OIDC-aware browser gateway such as oauth2-proxy in front of Shield's loopback HTTP listener. Register a dedicated confidential web application at the company identity provider with an exact callback such as `https://shield.company.example/oauth2/callback`. Configure authorization code flow with PKCE S256, secure cookies, state/nonce validation, the organization's issuer and client ID, and an MFA sign-in policy. Request claims for stable group IDs and either the signed `amr` array containing `mfa` or an issuer-specific assurance class that requires MFA. Confirm these claims in a real sign-in.

For oauth2-proxy configure `provider=oidc`, `oidc_issuer_url`, `client_id`, a protected client secret and cookie secret, `code_challenge_method=S256`, `pass_authorization_header=true`, `pass_host_header=true`, an upstream of `http://127.0.0.1:4387`, your HTTPS redirect URL and organization email-domain restrictions. The proxy must replace incoming Authorization headers with its verified ID token on every console request. Terminate HTTPS at the trusted gateway. Keep direct access to the upstream restricted. Use the provider's actual claim names and audience; access tokens for another application are rejected. [oauth2-proxy configuration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/)

Set these values in the console service environment or instance `.env` (example placeholders below).

```dotenv
SHIELD_PUBLIC_ORIGIN=https://shield.company.example
SHIELD_OIDC_ISSUER=https://id.company.example/realms/company
SHIELD_OIDC_JWKS_URL=https://id.company.example/realms/company/protocol/openid-connect/certs
SHIELD_OIDC_AUDIENCE=shield-console
SHIELD_OIDC_GROUP_ROLES={"id-for-it-admins":"admin","id-for-support":"helpdesk","id-for-auditors":"viewer"}
SHIELD_OIDC_GROUP_CLAIM=groups
```

Set `SHIELD_OIDC_MFA_ACR` only if that exact value is guaranteed by your issuer to represent MFA. Shield independently verifies RS256 ID tokens against the configured HTTPS key set, validates issuer, audience, validity window and MFA evidence, and requires exactly one mapped role. In this mode the local login-link endpoint is disabled. `shield login` prints the company console URL. The local-only mode continues to identify actions as `local-admin`.

| Role | Authority |
| --- | --- |
| Viewer | Inspect inventory, published status, health, audit, policy history and exports |
| Help desk | Viewer access plus issuing scoped reporting credentials for enabled devices and requesting temporary access |
| Administrator | Edit and publish policy, restore revisions, issue resource access credentials, approve or revoke requests, stage and promote releases |

Policy revisions record the issuer and subject of the operator who saved them. Audit entries identify who published policy, approved access or changed a rollout. The database is locally administered and mutable. Use an external audit system if your organization requires immutable retention.

## Endpoint TLS and reporting

Set `SHIELD_ACCESS_CERT` and `SHIELD_ACCESS_KEY` to absolute PEM paths for a trusted gateway hostname. Set `SHIELD_ACCESS_BIND` to the intended private interface and `SHIELD_ACCESS_PORT` to the port (default 4443). Restart the service. This listener exposes device APIs and the approved TCP gateway. The admin console stays on its own loopback port. Configure any firewall or load balancer to pass TLS/TCP to the gateway. It must be able to resolve and reach the resource hosts. Configure client trust for a private enterprise CA with `NODE_EXTRA_CA_CERTS` if needed.

In **Device health**, issue a reporting token for an enabled desktop/server profile. Deliver it in a protected file to that device only. Issuing a new token invalidates the old one. Schedule the following as a periodic managed job, for example every five minutes using Task Scheduler, launchd or a systemd timer. Use adequate privileges for the local probes.

```sh
shield check-in --console https://gateway.company.example:4443 --token-file /secure/shield-report.token
```

The server records receipt time and the running Shield CLI version. Windows reads BitLocker protection and encryption state, firewall profiles and the configured Edge/Assigned Access values. macOS checks FileVault, the application firewall and the machine-managed Chrome preferences file. Linux checks for a crypt device backing the root filesystem, common active firewall managers and the managed Chrome JSON policies. Inconclusive controls appear as **unknown**. The console compares the measured settings against the saved revisions for that device identity and records the latest matching revision at receipt. An unchanged profile can match a later revision. This is endpoint-reported configuration evidence. It does not attest to a tamper-proof device, active sessions, or effective browser policy from every possible source. Mobile devices and Docker workloads use their existing enrollment workflows.

## Policy preview and rollback

**Policy history** lists snapshots and compares the current draft to the last recorded publication for private access and DNS separately. For each device tag the preview lists added and removed destination tags, protocols and ports. The publish dialog shows that impact. On first publication or an upgrade with no corresponding snapshot, review the controller's existing policy separately. Out-of-band edits on Headscale or AdGuard are outside this comparison.

Select **Restore draft** for an older revision, inspect the new preview, then publish the affected services. Observe the endpoint health report or Intune result before treating an endpoint change as applied. Changing a device identity, removing a device, or disabling it invalidates its credentials and temporary grants; restoring an older draft requires re-enrollment for these credentials.

## Time-limited resource access

Create a private TCP resource. Under **Temporary access**, request one resource for one enabled device, record a reason and specify 1–1440 minutes. An administrator reviews and approves the request. With company SSO enabled, a different administrator must approve the request. Duration starts at approval. A separate resource-access token is available to administrators under **Device health**. Transfer it to the authorized endpoint via the company's secret channel.

```sh
shield connect --gateway https://gateway.company.example:4443 --resource payroll --token-file /secure/shield-access.token --port 15432
```

Connect the work client to the local TCP listener at `127.0.0.1:15432`. Preserve the original resource's TLS identity in application settings as appropriate. The gateway selects the stored destination, authorizes each new connection and closes existing tunnels at expiry or revocation. Gateway shutdown also closes tunnels. This path gives a contractor temporary access without adding a permanent Headscale grant. Remove any independently authorized routes if the resource must be reachable exclusively through the approval. The local TCP listener is accessible to other processes on that endpoint.

## Signed updates and pilot promotion

Install 0.3 or later once on the pilot endpoints using the private release archive. Older CLIs need this bootstrap to gain the updater. Generate a company Ed25519 key pair on an offline signing host; keep the private key there and restrict its OS permissions. Distribute the public key independently to the console and devices using your MDM or configuration management system. A release signed by a different organization is rejected unless its public key has been explicitly trusted.

```sh
shield release-keygen --private-key /secure/shield-release.key --public-key /secure/shield-release.pub
shield release-sign --archive ./personal-network-shield-0.3.0.tgz --private-key /secure/shield-release.key --out ./release-manifest.json
```

For future releases, substitute the approved new archive/version. Set `SHIELD_RELEASE_PUBLIC_KEY` on the console to the trusted public key file and `SHIELD_RELEASE_DIR` to a read-only archive mirror. Copy the archive there under the exact filename in the signed manifest. In **Signed updates**, upload the manifest and explicitly select the pilot devices. Each managed endpoint periodically runs:

```sh
shield update --console https://gateway.company.example:4443 --token-file /secure/shield-report.token --public-key /secure/shield-release.pub
```

Use the same npm global prefix and OS identity used for initial installation. For a custom prefix, add `--prefix PATH`. If npm is installed in a nonstandard location, set `SHIELD_NPM_CLI` to the absolute trusted npm-cli.js file. The client requests its assigned release, verifies the signature with its local trust anchor, validates the archive hash, size, package identity and strictly newer version, then uses npm offline with lifecycle scripts disabled. Signing authorizes the package's actual code; inspect source and archive before signing.

A successful installer result awaits confirmation. Run the **newly installed** CLI's check-in to report its actual version. **Promote** becomes effective only after every pilot has reported the target version since rollout start and within the last 24 hours. **Pause** stops new offers and downloads. A download already accepted may finish. **Resume** returns to the pilot gate. Fleet results show downloads, install results and confirmed versions. Finish the rollout when satisfied. Restart any long-running Shield processes after upgrading their installed package.
