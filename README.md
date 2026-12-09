# SECUREVPN base package

Version `0.1.4` is a fresh-install pilot for Ubuntu Server 24.04 LTS and 26.04 LTS. It installs WireGuard, the SECUREVPN dashboard, PostgreSQL, the policy controller and executor, bulk provisioning, and the access-expiry worker. It includes core service logs, health checks, local infrastructure monitoring, and an uninstall command that removes only SECUREVPN. Email, S3 backup, and ISP failover require later modules. This package does not migrate an existing production server.

## Install on the cloud test VM

1. Use a clean Ubuntu Server 24.04 LTS or 26.04 LTS VM. Provide a public IPv4 address or DNS name that reaches the VM's chosen WireGuard UDP port. Allow inbound UDP on that port in the cloud firewall. Allow SSH only from your administration network. If a target resource lives on a private network, the VM itself must be routed to it.
2. Copy or clone the package to that VM. Install Python 3 if the VM does not have it, then run the installer from the package directory.

   ```bash
   sudo apt update && sudo apt install -y python3
   sudo python3 installer.py doctor --install-deps
   sudo python3 installer.py install
   sudo python3 installer.py status
   ```

   The installer asks for the public VPN host, UDP port, private VPN client CIDR, allowed destination networks, dashboard name and listen address, HTTPS port, and initial admin credentials. It generates unique server and encryption keys and does not echo the admin password. The initial admin must change the password on first sign-in.

3. Keep the dashboard bound to `127.0.0.1` for the first pilot. From your computer, forward the HTTPS port through SSH and open `https://localhost:8443/login`. The initial certificate is self-signed. Verify or trust the generated certificate at `/var/lib/securevpn/tls/tls.crt` before entering credentials. You can substitute a matching trusted certificate and key under the same filenames before starting the dashboard on a public management address.

   ```bash
   ssh -N -L 8443:127.0.0.1:8443 test-admin@your-test-vm
   ```

The prerequisite check verifies the Ubuntu version, CPU architecture, Docker and Compose, free disk space, and kernel WireGuard support. The first install also checks for overlapping VPN routes and Docker subnets and verifies the requested listener addresses and ports. Dependency installation uses the VM's configured Ubuntu package repositories. Dependencies can also be installed manually and checked with `sudo python3 installer.py doctor`.

## Pilot acceptance checks

1. Sign in as the new admin. Create one test VPN user and download its configuration. Verify that `Endpoint` uses the address and port you supplied, `AllowedIPs` matches the chosen destinations, and `[Interface]` contains `MTU = 1280`.
2. Connect from an external client. Open the allowed test application, transfer a large file, and verify that an unallowed destination remains blocked. Check that the dashboard reports the peer and its handshake.
3. Verify the bulk workflow with one disposable entry in the generated template. Use a free VPN IP shown by the dashboard. Create, download, and delete only that disposable entry.
4. Reboot the VM. Check `sudo python3 installer.py status`, reconnect using the same test config, and run `sudo python3 installer.py install` again. The installer uses the saved deployment and keeps its keys and database.
5. Open **Infrastructure**. It should show the Ubuntu VM's detected local IPv4 address, configured VPN endpoint, CPU, RAM, disk containing SECUREVPN state, uptime, and the eight SECUREVPN Docker services. The installer starts `securevpn-infrastructure.service`, which refreshes the local snapshot about every ten seconds. No monitoring address is required.

If initialization stops, inspect the displayed service error and run the same installer again from the same package. For logs on the test VM, use:

```bash
sudo docker compose --env-file /var/lib/securevpn/etc/compose.env \
  -f /var/lib/securevpn/package/compose.yaml logs --tail 100
```

The database volume and `/var/lib/securevpn` contain installation state. Save the database, WireGuard server identity and credential encryption key together before migration or upgrade. Removing the state or using `docker compose down -v` destroys part of that state. Backups and upgrades are outside the pilot installer.

## Repeatable configuration

Edit a copy of `config/answers.example.json` to fit your test network. Use the non-mutating `plan` command first. In unattended mode the password must come from a separate `0600` file.

```bash
python3 installer.py plan test-answers.json
sudo python3 installer.py install --answers test-answers.json \
  --admin-password-file /root/securevpn-admin-password --yes --install-deps
```

## Private GitHub repository

Create an empty private repository and push only this directory. The package includes application source, the schema without data, built-in role definitions, and a GitHub Actions build workflow. Keep VPN profiles, generated configuration, certificates and keys, backups, tokens, and installer state on the VM or in approved secret storage.

```bash
test -d .git || git init -b main
git add .
git commit -m "Package SECUREVPN base pilot"
git remote add origin git@github.com:YOUR-ACCOUNT/securevpn.git
git push -u origin main
```

The workflow builds the four images on the main branch. Once the cloud pilot passes, tag the tested commit, attach a source archive to a private GitHub Release, and run **Build SECUREVPN base** manually against that tag to publish its images to GitHub Container Registry. Verify repository and image visibility before sharing access. On a provisioned server, authenticate to the private registry with pull access and run the same installer with:

```bash
sudo python3 installer.py install \
  --image-prefix ghcr.io/YOUR-ACCOUNT/securevpn --image-version 0.1.4
```

Use lowercase for the registry owner and repository. The pilot installer builds locally by default, so GitHub hosting and registry credentials are optional for the first VM test.

## Uninstall

To remove SECUREVPN completely from a server, run the uninstall command from the package directory:

```bash
sudo python3 installer.py uninstall
```

The command lists what it will delete and asks you to type `uninstall` to confirm. It removes:

- The SECUREVPN containers, the database volume with all VPN users and policies, and the SECUREVPN Docker networks
- The SECUREVPN images, and the PostgreSQL image if no other container uses it
- The `securevpn-infrastructure.service` monitor
- `/var/lib/securevpn`, which holds the WireGuard server keys, TLS certificate, secrets and settings

Docker, the packages installed by `doctor --install-deps`, and all other containers, volumes, networks and images stay unchanged. Only Docker resources labeled as part of the `securevpn` Compose project are removed. Existing VPN client configurations stop working, and the deletion cannot be undone. Back up `/var/lib/securevpn` and the database first if you might need them again. For scripted removal, add `--yes` to skip the confirmation. When the command finishes, you can delete the package directory itself.
