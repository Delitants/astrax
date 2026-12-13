# Management accounts

Sign in with your username and password over HTTPS. The initial account is
`admin`; upgrading preserves its existing password. There is no default password.

Administrators can open **Users** to create accounts, change roles, disable
access, reset passwords, or delete accounts. New accounts default to Viewer.
At least one enabled Administrator must remain.

| Role | Access |
| --- | --- |
| Administrator | Full configuration, accounts, credentials and API management |
| Operator | Monitoring and start/stop/restart of existing streams |
| Viewer | Read-only monitoring |

Operators cannot change stream configuration, retune or restart DVB cards,
manage softcams, or restart the server. Credential-bearing URLs, configuration
and raw logs are restricted to administrators. Permissions are enforced by the
server, not just by hidden buttons.

Every user can change their own password under **My account**. Changing a
password, role or enabled status signs out the affected user's sessions; other
users stay signed in. Sessions also expire after 30 minutes idle or 12 hours
from sign-in. Use separate accounts rather than sharing the administrator login.

## Reset a password

If another administrator can sign in, open **Users**, edit the account, enter
and confirm the new password, and save. It works for administrator accounts too.
This is the supported reset method in v0.1.2 and does not restart AstraX.

## Recover a locked-out administrator

Host recovery requires a build that lists `reset-admin-password` in the output
of `/opt/astrax/astrax --help`. **v0.1.2 and earlier do not include this
command.** Start the installed recovery-capable build at least once before
using it for recovery. Do not use a separate newer recovery binary against an
older or rolled-back service.

An authorized host administrator can recover an existing enabled Administrator
without knowing the old password. Schedule a maintenance window: AstraX must
be stopped, and restarting it signs out all management sessions. It does not
remove users, streams, settings, or API tokens. Do not delete the auth state,
remove lock files, or replace the state directory while AstraX is running.
First-run setup cannot reset an existing account.

On the Ubuntu systemd installation, run this in Bash in an authorized root
session on the host. Use an approved console that does not record password
input; do not pipe the password through `sudo` on a host that logs its stdin.
Replace `admin` with the existing username, and use the service's config path
and user if they differ from these defaults. Use a strong password of at least
12 characters. The password is not echoed or passed as an argument.

```bash
(
  set +x
  set +a
  set -euo pipefail
  unset password confirmation
  systemctl stop astrax.service
  test "$(systemctl show -p ActiveState --value astrax.service)" = inactive
  test "$(systemctl show -p MainPID --value astrax.service)" = 0
  IFS= read -r -s -p 'New password: ' password
  printf '\n'
  IFS= read -r -s -p 'Confirm password: ' confirmation
  printf '\n'
  if [ "$password" != "$confirmation" ]; then
    printf '%s\n' 'Passwords did not match.' >&2
    exit 1
  fi
  builtin printf '%s\n' "$password" | runuser -u astrax -- /opt/astrax/astrax \
    reset-admin-password --config /var/lib/astrax/astrax-config.json \
    --username admin --password-stdin
  unset password confirmation
  systemctl start astrax.service
)
```

Sign in over HTTPS with the new password. If recovery refuses or reports an
unconfirmed write, there is no automatic restart or retry; investigate before
attempting another reset. The command refuses pending setup, missing or unsafe
state, disabled accounts, and non-administrator accounts.
