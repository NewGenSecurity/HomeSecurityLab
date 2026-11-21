# Safety routine

The lab is built so that nothing run in it can reach my home network or the internet. Every exercise follows this routine.

## Standing controls

- The lab LAN and the attack network sit behind an OPNsense firewall.
- Block rules for the home network sit **above** the allow rules, so they always win. Blocks are logged.
- The attack network is also blocked from the firewall's admin interface, the SIEM and the internet.
- A rule that gives the attacker machine temporary internet for updates is disabled by default. It is never on while the vulnerable target is running.
- Isolation was verified with connection tests from the lab to home devices. All of them timed out.

## Before each exercise

1. Confirm a clean snapshot exists for every target and the attacker.
2. Disable the lab LAN's "allow to any" rule, which takes the whole lab offline.
3. Confirm the attack network's internet rule is off.

## During the exercise

- Target only lab machines. Never home addresses or anything on the internet.

## After the exercise

1. Roll every target back to its clean snapshot **first**.
2. Then re-enable the lab LAN's allow rule.
