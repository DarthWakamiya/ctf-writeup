# Fluffy Hack The Box Writeup

| Field | Value |
| --- | --- |
| **Machine** | Fluffy |
| **OS** | Windows (Server 2019 Build 17763) |
| **Domain** | `fluffy.htb` (`DC01.fluffy.htb`) |
| **IP** | `10.129.232.88` |
| **Difficulty** | Easy |

> [!Note]
> Fluffy is an Active Directory lab starting with an assumed-breach user (`j.fleischman`). The path covers SMB share enumeration, CVE-2025-24071 (Windows File Explorer spoofing) to capture NetNTLMv2 authentication, BloodHound ACL analysis for `GenericAll` / `GenericWrite` abuse via Shadow Credentials, Kerberos clock-skew troubleshooting, and ADCS ESC16 (`1.3.6.1.4.1.311.25.2` disabled globally) for Domain Admin.

---

## Enumeration

I started with the provided domain credentials (`j.fleischman` / `J0elTHEM4n1990!`) and enumerated SMB shares on `10.129.232.88` using `nxc smb`.

```bash
nxc smb $ip -u j.fleischman -p J0elTHEM4n1990! --shares
```

![SMB share enumeration showing READ,WRITE access on IT](images/shares.png)

The `IT` share stood out because `j.fleischman` had both `READ` and `WRITE` permissions. I connected to `IT` with `smbclient` and downloaded `Upgrade_Notice.pdf`, `KeePass-2.58.zip`, and `Everything-1.4.1.1026.x64.zip`.

![First page of Upgrade_Notice.pdf listing recent 2025 CVEs](images/pdf1.png)

![Second page of Upgrade_Notice.pdf with maintenance instructions](images/pdf2.png)

The other archives were standard installers, while `Upgrade_Notice.pdf` highlighted several 2025 CVEs, including **CVE-2025-24071** (Critical).

---

## Initial Foothold

### Understanding CVE-2025-24071

[CVE-2025-24071](https://github.com/ThemeHackers/CVE-2025-24071) is a Windows File Explorer spoofing / information disclosure vulnerability. When a crafted `.library-ms` file (an XML-based Windows Library definition) is extracted or previewed in Windows Explorer, Explorer parses `<simpleLocation><url>` entries and automatically initiates an outbound SMB connection to the specified UNC path without user interaction. Because Windows attempts NTLM authentication to that remote share, a listener like Responder can capture the victim's NetNTLMv2 hash.

### Capturing `p.agila`

I generated a `.library-ms` archive pointing to my tun0 IP (`10.10.15.222`), uploaded `exploit.zip` to the writable `IT` share, and started `responder -I tun0`.

```bash
smbclient -N //10.129.232.88/IT -U 'j.fleischman%J0elTHEM4n1990!'
put exploit.zip
```

Responder captured the NetNTLMv2 hash for `FLUFFY\p.agila`.

![Responder capturing NetNTLMv2 hash for p.agila](images/NTLM.png)

I cracked the hash with `hashcat` (mode `5600`) against `/opt/rockyou.txt` and recovered `prometheusx-303`.

![Hashcat cracking p.agila NetNTLMv2 hash](images/pw.png)

I verified the credentials against LDAP using `nxc ldap`.

![LDAP authentication check for p.agila](images/agila.png)

---

## Privilege Escalation

### BloodHound & Failed Kerberoasting / AS-REP Roasting

I collected BloodHound data with `bloodyad` and also checked for Kerberoastable and AS-REP Roastable accounts.

```bash
bloodyad --host 10.129.232.88 -u p.agila -p 'prometheusx-303' -d fluffy.htb get bloodhound
GetUserSPNs.py fluffy.htb/p.agila:$pw1 -request -dc-ip 10.129.232.88 -dc-host dc01.fluffy.htb
GetNPUsers.py fluffy.htb/p.agila:$pw1 -request -dc-ip 10.129.232.88 -dc-host dc01.fluffy.htb
```

`GetNPUsers.py` returned no entries, and `GetUserSPNs.py` returned TGS tickets for `ca_svc`, `ldap_svc`, and `winrm_svc`, none of which cracked.

![Kerberoasting output for service accounts](images/kerberoasting_failed.png)

In BloodHound, I saw that `p.agila` is a member of `Service Account Managers`, which has `GenericAll` over the `Service Accounts` group.

![BloodHound showing p.agila path to Service Accounts](images/blood_agila.png)

The `Service Accounts` group in turn has `GenericWrite` over `winrm_svc`, `ldap_svc`, and `ca_svc`.

![BloodHound showing Service Accounts GenericWrite over service accounts](images/service_acc.png)

### Rabbit Holes: Clock Skew & `pywhisker`

I added `p.agila` to `Service Accounts` using `bloodyad` and attempted a Shadow Credentials attack against `winrm_svc` with `certipy shadow auto`.

```bash
bloodyad -d fluffy.htb -u p.agila -p prometheusx-303 --host dc01.fluffy.htb add groupMember 'Service Accounts' p.agila
```

Initially, `certipy` failed with `KRB_AP_ERR_SKEW(Clock skew too great)`. Kerberos requires the client and KDC clocks to be within 5 minutes of each other (to prevent replay attacks); my local VM clock was ~7 hours behind `DC01`. When I ran `sudo systemctl stop ntp; sudo systemctl stop chrony`, neither unit was loaded, so I synced directly against the DC using `sudo ntpdate -u $ip` and `sudo hwclock -w`.

Before resolving the clock skew, I also tried `pywhisker` to add a Key Credential to `winrm_svc`.

![pywhisker adding KeyCredential to winrm_svc](images/pywhisker.png)

That path hit `KDC_ERR_CLIENT_NAME_MISMATCH` during PKINIT because the certificate principal did not match the target principal. Once I synced the clock with `sudo ntpdate -u $ip`, `certipy shadow auto` succeeded cleanly.

### Dumping `winrm_svc` and `ca_svc`

With the clock synchronized, `certipy shadow auto` retrieved the NT hash for `winrm_svc` (`33bd09dcd697600edf6b3a7af4875767`).

![certipy shadow auto retrieving winrm_svc NT hash](images/winrm_svc.png)

I also ran `certipy shadow auto` against `ca_svc` and obtained its NT hash (`ca0f4f9e9eb8a092addf53bb03fc98c8`).

![certipy shadow auto retrieving ca_svc NT hash](images/ca_svc.png)

I logged in as `winrm_svc` using `evil-winrm-py` and read `user.txt`.

![Reading user.txt as winrm_svc](images/user.png)

---

## Root

### ADCS Enumeration & ESC16

Running `certipy find` as `p.agila` only showed generic ESC2/ESC3 target remarks without an exploitable path.

![certipy find as p.agila showing non-exploitable remarks](images/find_esc.png)

However, running `certipy find` as `ca_svc` revealed **ESC16** on `fluffy-DC01-CA`, with `Disabled Extensions: 1.3.6.1.4.1.311.25.2`.

![certipy find as ca_svc identifying ESC16](images/certipy_esc16.png)

I confirmed this from the `winrm_svc` shell using `certutil`.

![certutil confirming DisableExtensionList contains 1.3.6.1.4.1.311.25.2](images/esc16.png)

### How ESC16 Works

OID `1.3.6.1.4.1.311.25.2` is the `szOID_NTDS_CA_SECURITY_EXT` extension, which embeds the user's `objectSid` into issued certificates for strong mapping. When it is disabled globally on the CA, the KDC falls back to weak mapping (matching the certificate's `SAN UPN` against `userPrincipalName`).

Because `ca_svc` is a member of `Cert Publishers` (which has `Enroll` permissions on `fluffy-DC01-CA`) and `Service Accounts` has `GenericWrite` over `ca_svc`, I could temporarily set `ca_svc`'s `userPrincipalName` to `administrator`, request a certificate, and then restore `ca_svc`'s UPN.

![BloodHound showing ca_svc membership in Cert Publishers](images/cert_publish.png)

### Exploiting ESC16 for Domain Admin

First, I read `ca_svc`'s current attributes with `certipy account`.

![Reading ca_svc attributes before UPN modification](images/upn.png)

Next, I updated `ca_svc`'s `userPrincipalName` to `administrator` and verified the change.

![Updating ca_svc userPrincipalName to administrator](images/upn2.png)

I requested a certificate from `fluffy-DC01-CA` using the `User` template, which produced `administrator.pfx`.

![Requesting administrator.pfx via certipy req](images/pfx_admin.png)

I immediately restored `ca_svc`'s `userPrincipalName` back to `ca_svc@fluffy.htb`, synced the clock again, and authenticated with `administrator.pfx` using `certipy auth` to obtain the Administrator NT hash (`8da83a3fa618b6e3a00e93f676c92a6e`). Finally, I connected via `evil-winrm-py` and read `root.txt`.

![Authenticating as Administrator and reading root.txt](images/root.png)

---

## Lessons Learned

- **Clock Synchronization in Kerberos:** `KRB_AP_ERR_SKEW` is a common blocker when using PKINIT/Shadow Credentials against an isolated AD lab. Syncing directly with the DC (`ntpdate -u $ip`) resolves it immediately.
- **Debugging Errors:** Hitting `KDC_ERR_CLIENT_NAME_MISMATCH` with `pywhisker` and `INSUFF_ACCESS_RIGHTS` before group membership propagation reinforced the value of reading error messages carefully.
- **ADCS ESC16:** Even when `User Specified SAN` is disabled, disabling `1.3.6.1.4.1.311.25.2` globally allows weak UPN mapping if an attacker controls an account's `userPrincipalName` and has enrollment rights.

---

## Tools & References

| Tool / Reference | Purpose |
| --- | --- |
| `nxc` / `smbclient` | SMB share enumeration and file transfer |
| `responder` / `hashcat` | NetNTLMv2 capture and offline cracking |
| `bloodyad` / BloodHound | AD ACL enumeration and group modification |
| `certipy` | Shadow Credentials (msDS-KeyCredentialLink) and ADCS ESC16 exploitation |
| `evil-winrm-py` | WinRM shell access |
| [NetExec krb5.conf Guide](https://www.netexec.wiki/smb-protocol/generate-krb5.conf-file) | Kerberos configuration reference |
| [Shadow Credentials Attack](https://www.hackingarticles.in/shadow-credentials-attack/) | `msDS-KeyCredentialLink` abuse reference |
| [ADCS ESC16 Guide](https://www.hackingarticles.in/adcs-esc16-security-extension-disabled-on-ca-globally/) | ESC16 exploitation reference |
| [CVE-2025-24071](https://github.com/ThemeHackers/CVE-2025-24071) | Windows File Explorer Spoofing Vulnerability |
