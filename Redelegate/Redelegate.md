# HackTheBox - Redelegate

| Info | Detail |
| --- | --- |
| **Machine** | Redelegate |
| **OS** | Windows Server 2022 (Domain Controller) |
| **Difficulty** | Hard |
| **Platform** | Hack The Box |
| **Target** | `10.129.234.50` (`dc.redelegate.vl`, `redelegate.vl`) |

> [!Note]
> just enjoy...

## Enumeration

The initial scan showed the usual DC surface plus 2 interesting services, anonymous FTP on 21 and MSSQL on 1433.

```text
21/tcp    open  ftp            Microsoft ftpd (anonymous login allowed)
53/tcp    open  domain
80/tcp    open  http           Microsoft IIS httpd 10.0
88/tcp    open  kerberos-sec
[...]
1433/tcp  open  ms-sql-s       Microsoft SQL Server 2019
[...]
5985/tcp  open  wsman
```

FTP was the way in. With `anonymous` / empty password I could list and download 3 files, `CyberAudit.txt`, `TrainingAgenda.txt`, and `Shared.kdbx`.

![Anonymous FTP session listing the 3 exposed files](images/ftp.png)

2 of those files are gold. `CyberAudit.txt` complains about weak user passwords and dangerous ACLs, which sets the tone for the whole box. `TrainingAgenda.txt` is even better, because one session is literally titled "Weak Passwords" with the quote *"Why 'SeasonYear!' is not a good password"*.

That quote is the hint for the KeePass master password. The `Shared.kdbx` file is a KeePass 2.x database, so it is useless without that password.

good to know.., when pulling a binary file like `.kdbx` over FTP, switch to `binary` mode first. In ASCII mode the client warns about bare linefeeds and the file can end up corrupted, which silently produces a wrong hash.

## Initial Foothold

### Cracking the KeePass vault

I extracted the hash for John/hashcat.

```bash
keepass2john Shared.kdbx > keepass.hash
```

The hash looks like `$keepass$*2*600000*0*<salt>*<transform seed>*<iv>*<start bytes>*<content hash>`. The `2` is the KDBX version, `600000` is the number of AES-KDF rounds, and `0` is the AES cipher. That round count makes the hash deliberately slow. On my machine hashcat mode `13400` managed only around 18 H/s, so rockyou.txt alone was projected to take nine days. Brute force was clearly the wrong idea.

Instead I used the hint. The password pattern is season + year + `!`, so I generated a small targeted wordlist with Fall/Autumn/Winter/Spring/Summer, all four-digit years, and a trailing `!`.

```python
seasons = ["Fall", "Autumn", "Winter", "Spring", "Summer"]
for season in seasons:
    for year in range(0, 10000):
        print(f"{season}{year:04d}!")
```

![Season-based candidate wordlist](images/season.png)

John cracked it almost instantly.

```text
Fall2024!        (Shared)
```

![John recovering the vault password](images/cracked.png)

Opening the vault with `keepassxc-cli` showed several groups and entries: `IT/FTP`, `IT/FS01 Admin`, `IT/WEB01`, `IT/SQL Guest Access`, `HelpDesk/KeyFob Combination`, and `Finance/Timesheet Manager`, `Finance/Payrol App`. The SQL Guest Access entry is what mattered next.

### MSSQL to domain users

The `SQLGuest` account from the vault worked as a local SQL login.

```bash
nxc mssql redelegate.vl -u SQLGuest -p 'zDPBpaF4FywlqIv11vii' --local-auth
```

![MSSQL login as SQLGuest](images/nxc_mssql.png)

From there `--rid-brute` enumerated domain accounts through the SQL server itself, which is a classic way to map users when you only have a SQL login. I cleaned the output into a username list and sprayed the season passwords against SMB.

![RID brute force output through MSSQL](images/nxc_brute.png)

```bash
nxc smb 10.129.234.50 -u valid_user.txt -p season.txt --continue-on-success
```

One hit.

```text
[+] redelegate.vl\Marie.Curie:Fall2024!
```

![Marie.Curie validated after spraying](images/nxc_marie.png)

Marie reused the KeePass master password, which is exactly the "weak user passwords" the audit complained about.

Before BloodHound, I also tried kerberoasting to find a crackable service account hash. It did not lead anywhere useful on this box.

![Kerberoasting attempt that went nowhere](images/try_kerberoasting.png)

### BloodHound and a forced password change

With Marie's credentials I collected BloodHound data and looked at the shortest path to Domain Admin. Marie is a member of `HelpDesk`, and that group has `ForceChangePassword` over `Helen.Frost`.

![ForceChangePassword edge in BloodHound](images/SeForceChangePW.png)

That right is simple to abuse.

```bash
bloodyad --host dc.redelegate.vl -u Marie.Curie -p 'Fall2024!' set password 'Helen.Frost' 'Password@123'
```

Helen could log in over WinRM, so I finally had an interactive shell on the DC.

![WinRM session as Helen.Frost](images/helen_winrm.png)

![User.txt](images/user.png)

got the user..

## Privilege Escalation

### SeEnableDelegationPrivilege

(inside winrm shell) `whoami /priv` as Helen showed `SeMachineAccountPrivilege`, `SeChangeNotifyPrivilege`, `SeIncreaseWorkingSetPrivilege`, and the important one, `SeEnableDelegationPrivilege`. (below screenshot here is via nxc)

![SeEnableDelegationPrivilege in Helen's token](images/helen_SeEnable.png)

`SeEnableDelegationPrivilege` ("Enable computer and user accounts to be trusted for delegation") is not a delegation type by itself. It is the permission to configure delegation settings on other AD objects. it lets the holder set `TRUSTED_FOR_DELEGATION` or `TRUSTED_TO_AUTH_FOR_DELEGATION` in `userAccountControl` and write `msDS-AllowedToDelegateTo`. Normally only DCs hold it, so Helen having it is a serious misconfiguration.

To put the 3 delegation flavours side by side:

| Type | What it means | Attribute / flag |
| --- | --- | --- |
| Unconstrained | The account can impersonate anyone to any service | `TRUSTED_FOR_DELEGATION` (`0x80000`) |
| Constrained | The account can impersonate users only to specific services | `msDS-AllowedToDelegateTo` (+ optionally `TRUSTED_TO_AUTH_FOR_DELEGATION`) |
| RBCD | The target decides who may delegate to it | `msDS-AllowedToActOnBehalfOfOtherIdentity` on the target |

Helen also had `GenericAll` over the machine account `FS01$`, which means she can do anything to it, including reset its password and change its `userAccountControl`.

![GenericAll over FS01$ in BloodHound](images/genericALl.png)

RBCD was a dead end here because `MachineAccountQuota` is 0, so no new machine account can be created to point at the DC. Constrained delegation was the path.

### Configuring constrained delegation

I took over `FS01$` step by step.

```bash
bloodyad --host dc.redelegate.vl -u Helen.Frost -p 'Password@123' set password 'FS01$' 'Password@123'
bloodyad --host dc.redelegate.vl -u Helen.Frost -p 'Password@123' add uac 'FS01$' -f TRUSTED_TO_AUTH_FOR_DELEGATION
bloodyad --host dc.redelegate.vl -u Helen.Frost -p 'Password@123' set object 'FS01$' msDS-AllowedToDelegateTo -v 'cifs/dc.redelegate.vl'
```

A small rabbit hole here, I first added `TRUSTED_FOR_DELEGATION` (unconstrained) because that is the flag people usually see. Verification with `nxc ldap --find-delegation` showed `FS01$` as "Unconstrained", which does not help for S4U. The flag that actually enables protocol transition is `TRUSTED_TO_AUTH_FOR_DELEGATION` (`0x1000000`), so I added that as well and verified `userAccountControl` and `msDS-AllowedToDelegateTo` through LDAP.

![Checking the delegation flags on FS01$](images/check.png)

![msDS-AllowedToDelegateTo verified on FS01$](images/check1.png)

### S4U2Self and S4U2Proxy

With the SPN in the delegation list, I requested a ticket as the DC machine account.

```bash
getST.py -dc-ip 10.129.234.50 'redelegate.vl/FS01$:Password@123' \
  -spn 'cifs/dc.redelegate.vl' -impersonate 'dc'
```

How this works, simply. `S4U2Self` asks the KDC for a service ticket to `FS01$` issued in the name of `dc`. `FS01$` is allowed to do that because of `TRUSTED_TO_AUTH_FOR_DELEGATION` (protocol transition). `S4U2Proxy` then takes that ticket and asks for a new ticket to `cifs/dc.redelegate.vl`, which the KDC allows because that SPN is in `FS01$`'s `msDS-AllowedToDelegateTo`. The result is a usable ticket for the DC's service as the DC machine account.

## Root

The DC machine account is effectively the domain controller itself, so the ticket was enough to DCSync.

```bash
export KRB5CCNAME='dc@cifs_dc.redelegate.vl@REDELEGATE.VL.ccache'
secretsdump.py -k -no-pass dc.redelegate.vl -just-dc-user administrator
```

That returned the Administrator NT hash `ec17f7a2a4d96e177bfd101b94ffc0a7`, and pass-the-hash over WinRM gave a shell.

```bash
evil-winrm-py -i 10.129.234.50 -u Administrator -H ec17f7a2a4d96e177bfd101b94ffc0a7
```

`root.txt` was on the Administrator desktop.

![WinRM as Administrator after pass-the-hash](images/root.png)

## Lessons Learned

- Anonymous FTP must never expose configuration or credential stores. A KeePass vault, an audit note, and a training agenda in one place are a complete attack chain by themselves.
- Internal documents leak password policy and habits. "SeasonYear!" in a training agenda was enough to crack a 600k-round KeePass vault with a 50k-candidate wordlist.
- Password reuse turned the vault password into a domain user password, and MSSQL became a reconnaissance proxy for the whole domain.
- `SeEnableDelegationPrivilege` is equivalent to "can configure delegation on any object". It should be treated as tier-zero. Combined with `GenericAll` over a machine account it is a direct path to domain compromise through constrained delegation with protocol transition.
- The difference between `TRUSTED_FOR_DELEGATION` and `TRUSTED_TO_AUTH_FOR_DELEGATION` matters. Verify with `--find-delegation` and by reading `userAccountControl` instead of guessing.

## Tools & References

| Tool | Purpose |
| --- | --- |
| `nmap` | Port and service enumeration |
| `ftp` | Anonymous FTP access |
| `keepass2john` | Extract KeePass hash from `.kdbx` |
| `john` / `hashcat` (`-m 13400`) | Crack the KeePass master password |
| `keepassxc-cli` | Read vault entries |
| `nxc` (`mssql`, `smb`, `ldap`) | MSSQL enumeration and RID brute, SMB spraying, LDAP delegation checks |
| `mssqlclient.py` | MSSQL access |
| `BloodHound` | AD attack path analysis |
| `bloodyAD` | ACL abuse and delegation configuration |
| `getST.py` | S4U2Self / S4U2Proxy ticket retrieval |
| `secretsdump.py` | DCSync |
| `evil-winrm-py` | Remote shell, including pass-the-hash |

References
- [Constrained Delegation Abuse](https://www.hackingarticles.in/kerberos-constrained-delegation-exploitation/)
- [`SeEnableDelegationPrivilege`](https://tldrbins.github.io/seenabledelegationprivilege/)
- [HackTricks Active Directory delegation pages](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/constrained-delegation.html)
