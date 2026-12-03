# viso-auth

Sign-in credentials for Freenet apps, checked offline. A
[Viso](https://github.com/scobru/viso) persona delegates an app key for one app
(`wd1.` certificate), and proves it is a person with an anonymous PoH badge
(`poh:github`, `poh:google`) or a Freenet ghostkey. `Credential::check` verifies
all of it with no network access and no clock, so contracts can run it too.

Used by freewiki and fedlink. The `fixtures` feature has a throwaway issuer for tests.

AGPL-3.0-or-later (it builds on `viso-core`).
