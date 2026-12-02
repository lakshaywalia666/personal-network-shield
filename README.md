# Personal Network Shield

A private administrator console for company devices and workloads. Assign access groups, publish private resource grants and maintain organization DNS block rules across physical machines, virtual machines and AWS EC2. Headscale supplies the private network, AdGuard Home supplies DNS filtering, and the dashboard generates the appropriate enrollment and management files for each platform.

## Install the CLI on company infrastructure

Version 0.3 includes company SSO with MFA and roles, device health and policy confirmation, policy preview and rollback, expiring resource access, and signed pilot-to-fleet updates. [Company controls setup](docs/company-controls.md)

Install Node.js 24 or newer with npm on the administrator's Windows, macOS or Linux host. A company can use a physical machine, a VM or an EC2 instance. If you have read access to the private repository, authenticate GitHub CLI and download the versioned installation archive.

```sh
gh release download v0.3.0 --repo lakshaywalia666/personal-network-shield --pattern "personal-network-shield-0.3.0.tgz" --pattern "SHA256SUMS" --pattern "release-manifest.json" --pattern "shield-publisher.pub"
npm install --global --ignore-scripts ./personal-network-shield-0.3.0.tgz
shield --version
shield init
shield start
```

Before installing, compare the archive's SHA-256 with the release checksum. Use `Get-FileHash ./personal-network-shield-0.3.0.tgz` in PowerShell, `sha256sum -c SHA256SUMS` on Linux or `shasum -a 256 -c SHA256SUMS` on macOS. IT can distribute the verified archive through its internal software repository. Recipients can run the npm command against that file without a GitHub account. The package has zero third-party runtime dependencies and runs under the OS account hosting the instance.

In a second terminal on that host, run `shield login` and open the resulting one-time link. For a remote host, use the loopback port forward described below. `shield start` runs in the foreground and can be supervised by the company's service manager. Use the same OS account, port and instance directory for login and startup. In PowerShell environments that restrict npm's generated PowerShell shims, use `npm.cmd` and `shield.cmd`.

`shield init` prints the instance directory and copies the integration settings template, deployment guide and network Compose templates there. Configure that instance's `.env` and restart the console after changes. Each company supplies its own controller, DNS service and optional Intune tenant. Running init again preserves edited files. The default instance lives under the account's local application data on Windows, Application Support on macOS or XDG data home on Linux. To select a dedicated absolute path, set `SHIELD_HOME` before running CLI commands. Use distinct `SHIELD_PORT` values for instances on one host.

For upgrades, stop the console, back up the instance directory and install the next approved archive under the same account. To roll back, stop the console, restore the matching backup and reinstall the previous archive. To remove the CLI, run `npm uninstall --global personal-network-shield`. The company retains its instance directory. Existing source installations can continue to use their original launcher. To adopt the CLI with existing data, stop the source instance, set `SHIELD_STATE_DIR` in the new instance's `.env` to the absolute path of its existing `.state` directory, and transfer the integration settings before starting the CLI.

### Enroll an employee device or server from the terminal

Install the CLI package and the Tailscale client on the authorized endpoint. In the dashboard create a device, assign its group, publish private access and download its enrollment guide. On the controller generate a short-lived single-use key for the exact device tag. Deliver the key through your company secret channel and store it in an administrator-readable file on the endpoint. With the Tailscale service running, execute the following with sufficient permission to configure the client.

```sh
shield enroll --controller https://control.company.example --device ops-laptop --key-file ./enrollment.key
```

Use your company's HTTPS controller and the device ID from its guide. The key binds the device to its assigned tag. The command passes only the key file's path to the client. After enrollment, remove the spent file, confirm the identity in Headscale and test an allowed and denied resource. Mobile devices use their platform enrollment guide and Docker workloads use their exported Compose file.

## Open the dashboard from a source checkout

Install Node.js 24 or later. On the IT administrator's computer, run `Start-Shield.cmd` from the project folder or run the command below. Open the one-time sign-in link printed in that terminal. For a fresh link while the service is running, use `node server.mjs login` in the same folder and environment.

```sh
node --env-file-if-exists=.env server.mjs
```

The console binds to `127.0.0.1:4387`. The one-time link expires after five minutes. Browser sessions expire after eight hours or on server restart. Use an admin-only computer and restrict the project folder and any credential files to IT. Anyone who can execute code as that OS user can administer this local console. Keep its port on loopback. SQLite stores policy revisions, service publication records and the local change log in `.state/`. Back up this directory with the console stopped. The latest 100 events appear in the UI.

1. Under **Private resources**, add the name, hostname and TCP port of a work service. Under **Access groups**, grant that resource to a group.
2. Under **Device profiles**, choose the operating system or container runtime, hosting environment and access group. For a Windows workstation, enter the BIOS serial, employee Entra sign-in and work hostnames. The first host is the kiosk home page. Mac and Linux profiles can optionally include a Chrome allowlist. Include sign-in hosts needed by the work application.
3. Under **DNS filtering**, enter any additional advertising or tracking domains to block. Enable a maintained DNS filter subscription on the resolver for general ad blocking.
4. Review **Deployments**. Export files locally or publish to individually configured services. Saving a policy changes the database. Publishing sends one revision to one service and reads the result back. Check enforcement separately on the laptop. A partial or timed-out publish can be retried with the desired revision.

## Platform options

Every enabled device has a downloadable enrollment guide in **Deployments**. It includes its controller URL, unique device tag, and steps for its platform and hosting environment. Publishing private access applies the group grants. Each enrolled client must also accept organization DNS to use the deployed resolver. Profiles created with the original dashboard open as Windows workstations.

| Platform | Device-specific export or action |
| --- | --- |
| Windows workstation | Intune or PowerShell work profile for the named employee, plus a private access enrollment guide |
| Windows Server | Windows client enrollment and unattended-mode instructions |
| macOS | Client enrollment and an optional Chrome managed-preferences plist for the MDM preference domain `com.google.Chrome` |
| Linux | Client enrollment and an optional Chrome managed policy JSON for `/etc/opt/chrome/policies/managed/` |
| Docker container | Compose file with a Tailscale sidecar, persistent identity volume, file-mounted enrollment secret and SOCKS5 proxy for the workload |
| iOS / iPadOS and Android | Mobile enrollment guide using the custom controller and an administrator-verified device tag |

**Virtual machines and AWS EC2** are hosting choices. Select the actual guest OS, or Docker for an individual containerized workload. Join each instance after provisioning. A rebuilt guest needs a fresh identity. A Chrome allowlist covers managed Chrome. Whole-device application restrictions on macOS, Linux and mobile require the appropriate OS management system. The Docker export covers applications configured to use its SOCKS5 proxy with remote DNS. [Client configuration](https://tailscale.com/docs/how-to/set-up-custom-coordination-server) · [Container parameters](https://tailscale.com/docs/features/containers/docker/docker-params) · [Chrome URL allowlist](https://chromeenterprise.google/policies/url-allowlist/)

### Run the console on a VM or EC2

The Node.js launch command works on Windows, macOS and Linux. For Docker on a Linux host, run `docker compose up -d --build` at the repository root with Compose 2.24 or later. The console runs as the image's unprivileged node user, stores SQLite in a named volume and listens on the host loopback interface. Use `docker compose exec console node server.mjs login` to generate a sign-in link.

For a remote Linux VM or EC2 host, forward local port 4387 through your existing SSH or Systems Manager connection and open the one-time link on your admin computer. For example, use `ssh -N -L 127.0.0.1:4387:127.0.0.1:4387 admin@your-host`. Keep port 4387 closed in the security group. The client and controller require separate setup. Creating a device profile does not provision a cloud machine.

## Private access and DNS

Use dedicated pilot services. Publishing replaces the complete Headscale grant policy and owns the AdGuard custom-rule list. Retain backups before adoption. AdGuard subscriptions are configured separately. Private grants authorize an enrolled **device tag** to contact a **resource tag** on a TCP port. Require employee SSO and MFA at the work application to identify the person. A device profile in the dashboard is inventory until IT enrolls and tags the corresponding machine. The resource hostname is for inventory and routing setup. Enforcement uses its assigned tag.

### Start the control server

Use a Linux host with Docker Compose, public DNS for the controller, and reachable TCP 80/443 and UDP 3478. Make a local copy of `network/headscale.example.yaml` called `network/headscale.yaml`. Change the two control-server hostname fields and the private MagicDNS base domain. Use distinct public control and private DNS suffixes. From `network/`, initialize **a new database only** with an explicit denial before admitting peers.

```sh
docker compose -f control.compose.yaml run --rm headscale --force policy set -f /etc/headscale/deny-all.json --bypass-grpc-and-access-database-directly
docker compose -f control.compose.yaml up -d
docker compose -f control.compose.yaml exec headscale headscale policy get
docker compose -f control.compose.yaml exec headscale headscale apikeys create --expiration 24h
```

Store that API key in the admin computer's private `.env` using `.env.example` as the template. Set `HEADSCALE_URL` to the controller HTTPS origin. Restart the dashboard, then publish **Private access**. Rotate the key when it expires. The template uses one self-hosted relay. Back up the control volume including the database, keys and TLS cache. [Headscale configuration](https://github.com/juanfont/headscale/blob/v0.29.8/config-example.yaml) · [Access grants](https://github.com/juanfont/headscale/blob/v0.29.8/docs/ref/policy.md)

### Enroll the machines

In Headscale, create a separate short-lived, single-use auth key tagged for each machine. Run the Tailscale client on that machine with your controller as its login server. For example, after publishing a device with the ID `ops-laptop`, use the following on the controller.

```sh
docker compose -f control.compose.yaml exec headscale headscale preauthkeys create --tags tag:device-ops-laptop
```

Use `tag:shield-dns` on the resolver. On each work application host use `tag:app-<resource-id>`. Restrict its work service to the private interface or use an internal firewall so the public internet cannot reach it by another path. Configure the work hostname to resolve to that service's overlay address, and give the site a trusted HTTPS certificate. Keep tags exclusive to the intended hosts. For decommissioning, suspend the device, publish access, and expire or delete its enrollment in Headscale before reusing its ID. [Node registration](https://github.com/juanfont/headscale/blob/v0.29.8/docs/ref/registration.md)

### Start the resolver

On the enrolled Linux resolver host, run `tailscale set --accept-dns=false` to keep its upstream independent. Set `RESOLVER_IP` to its overlay IPv4 address and start `docker compose -f resolver.compose.yaml up -d`. Visit port 3000 locally or through an authenticated SSH forward. In the first-run wizard, use port **3000** for the web UI, bind both services to all interfaces **inside the container**, and choose an admin password. Compose publishes the wizard and administration API on host loopback and DNS on the overlay address. Configure an upstream resolver, enable protection and the AdGuard DNS filter, and confirm the subscription has loaded. Keep the DNS query log retention appropriate for employee devices. [AdGuard Home configuration](https://github.com/AdguardTeam/AdGuardHome/wiki/Configuration)

Reach the resolver API from the admin computer over a private HTTPS endpoint or an SSH forward to `127.0.0.1`. Set `ADGUARD_URL`, `ADGUARD_USER` and `ADGUARD_PASSWORD` on the admin computer and restart the dashboard. Publish DNS rules. Verify both UDP and TCP queries from an enrolled pilot laptop. In the controller config, put the resolver IP under `dns.nameservers.global`, enable `dns.override_local_dns` and restart Headscale. Configure the managed Windows client to accept organization DNS. DNS filtering covers requests sent through that resolver. Ads and legitimate content served from the same hostname can require browser-level content filtering.

## Windows work-only pilot

Use a company-owned, supported Windows 11 Pro, Enterprise or Education laptop with Microsoft Edge, Intune enrollment, a standard employee account and separate IT recovery credentials. This profile supports browser-based jobs. Desktop applications require a separately designed multi-app Assigned Access or App Control policy.

1. Register the device with Windows Autopilot and assign a user-driven Entra join profile with **Standard user**. Enroll before handoff. Restrict who can sign in locally to the intended worker and IT recovery administrators. Check actual local Administrators membership. Store BitLocker recovery keys in the tenant, require Secure Boot, and manage firmware boot settings using the hardware vendor's supported controls. Use a separate IT account with Windows LAPS and confirm recovery access before assigning the kiosk.
2. Install the Tailscale client as a managed application, enroll the laptop with its unique device tag, and configure Windows client policies for unattended mode, always-on connection and organization DNS. Set `UnattendedMode=always`, `AlwaysOn.Enabled=true`, `AlwaysOn.OverrideWithReason=false`, and `UseTailscaleDNSSettings=always` using the client's supported management templates. Restrict the login server to the organization. Verify the actual client policy before handoff. [Tailscale system policies](https://tailscale.com/docs/features/tailscale-system-policies)
3. Export the device's PowerShell profile from **Deployments** and review it. Assign it as an Intune Windows platform script to a group containing just that pilot device. Use **SYSTEM**, a **64-bit PowerShell host** and the appropriate signature policy. The script checks the BIOS serial before writing settings. It assigns the named user an Edge single-app kiosk and applies mandatory machine-wide Edge policies including an exact-host allowlist and download restrictions. Make this profile the sole owner of those Edge keys on the pilot computer. IT can remove the Assigned Access configuration and restore its prior Edge settings through its management channel.
4. To publish updates from the dashboard, create a dedicated Intune platform script named `Shield / <device-id>`, assigned to that single-device group, configured as SYSTEM, 64-bit, with signature enforcement off for the unsigned pilot. Map its GUID in `INTUNE_SCRIPT_IDS`. Configure `INTUNE_TENANT`, `INTUNE_CLIENT` and `INTUNE_SECRET` for a tenant-approved Graph application with the `DeviceManagementScripts.ReadWrite.All` application permission. Keep the credential on the admin computer and restrict the service principal and its lifetime. The publisher updates only mapped scripts and verifies the returned content. For signed-script environments, export, sign and deploy through your existing process. Graph's beta platform-script contract can change. [Platform scripts](https://learn.microsoft.com/en-us/intune/device-management/tools/run-powershell-scripts-windows) · [Graph script resource](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-devicemanagementscript?view=graph-rest-beta)
5. Before handoff, check Intune's per-device script result, sign in as the worker, and repeat the tests on office Wi-Fi, a home hotspot, and offline. Verify the approved app loads, an unapproved site and ungranted resource fail, only approved accounts can use the SaaS tenant, downloads and local app launches are restricted, and sign-out returns to an authorized sign-in screen. Verify document upload/open dialogs, captive portal behavior, OS updates, support access, suspension during an existing connection, and the policy after reboot. Configure Edge keyboard-shortcut policy and application-side tenant restrictions as required by the app. [Assigned Access](https://learn.microsoft.com/en-us/windows/configuration/assigned-access/configuration-file) · [Edge kiosk controls](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-configure-kiosk-mode)

Cached OS restrictions continue away from the office. Remote changes require the device or service to reconnect. A physical holder can power off, erase or replace hardware. Autopilot registration, disk encryption, and denying corporate access to an unenrolled device address different parts of that risk. Test reset and re-enrollment on a spare device. IT-initiated **Autopilot Reset** preserves the Entra and Intune connections on supported devices. A full reimage follows the registered device's online setup and enrollment flow. Publish revocation to Headscale and revoke work-app sessions when offboarding. [Autopilot Reset](https://learn.microsoft.com/en-us/windows/deployment/windows-autopilot/windows-autopilot-reset) · [Autopilot FAQ](https://learn.microsoft.com/en-us/autopilot/faq)

## Verification and scope

Run `node --test test/*.test.mjs`. Tests cover deny-by-default policy compilation, device separation, input validation, dashboard sign-in, cross-origin write rejection, edit conflicts, persistence and publisher readback. The pilot also used real Headscale 0.29.8 and AdGuard Home 1.0.0 to check policy updates, revocation, and blocked and allowed DNS responses on loopback.

Production deployment requires tenant and device validation. Device health is agent-reported. Provider group synchronization, high availability and browser cosmetic filtering remain outside this implementation. [Company controls](docs/company-controls.md) · [Twingate architecture](https://www.twingate.com/docs/how-twingate-works)
