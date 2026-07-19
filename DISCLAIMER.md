# Disclaimer & Responsible Use

## Authorized use only

This software is intended **solely** for security testing of systems that you:

- **own**, or
- have **explicit, written authorization** to test (for example: a signed penetration-testing agreement, a documented internal assessment, or a bug-bounty program whose scope explicitly includes the target).

Using this tool to scan, enumerate, or otherwise interact with computer systems, networks, or applications **without authorization is illegal** in most jurisdictions and may violate laws including (but not limited to) the U.S. Computer Fraud and Abuse Act (CFAA), the U.K. Computer Misuse Act, the EU directive on attacks against information systems, and equivalent legislation elsewhere.

## What this tool is — and is not

This is a **reconnaissance orchestrator**. It performs information-gathering activities (DNS enumeration, port/service discovery, content discovery, technology fingerprinting, and OSINT aggregation) by coordinating well-known, publicly available security tools.

- **WAF handling** in this tool means *detecting* a web application firewall and *throttling requests / rotating user-agents to avoid false-positive blocking* during legitimate authorized testing. It does **not** include exploitation payloads, evasion techniques designed to defeat security controls, or any capability intended to gain unauthorized access.
- This tool does **not** perform exploitation, privilege escalation, lateral movement, data exfiltration, or any post-exploitation activity.

It is the same category of openly published tooling used by professional security testers and bundled in distributions such as Kali Linux.

## Your responsibility

By using this software you agree that:

1. You are **solely responsible** for ensuring you have proper authorization before testing any target.
2. You will comply with all applicable laws, regulations, and the rules of engagement governing your testing.
3. You will respect the rate limits, scope boundaries, and conditions of any engagement you operate under.
4. The authors and contributors are **not responsible or liable** for any misuse, damage, or legal consequences arising from the use of this software.

## No warranty

This software is provided "as is", without warranty of any kind. See [LICENSE](LICENSE) for the full terms.

## If you are unsure

If you do not have clear, documented authorization to test a target, **do not use this tool against it.** When in doubt, obtain written permission first. Reconnaissance is the opening phase of security testing, but it is still active interaction with a system and is treated as such under the law.
