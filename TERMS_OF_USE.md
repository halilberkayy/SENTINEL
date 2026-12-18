# SENTINEL Terms of Use

These are the working rules this project expects from anyone who runs SENTINEL. The right
to use, change and share the code comes from the Apache License 2.0 in [LICENSE](LICENSE),
and these rules take none of it away. The duty to get authorization comes from the law, which
applies whatever either document says.

[Türkçe](docs/KULLANIM_SARTLARI.md)

## 1. Authorization comes first

Run SENTINEL only against:

- systems you own,
- systems covered by a signed Statement of Work and Rules of Engagement, or
- hosts a bug bounty program lists as in scope, under that program's rules.

Get the authorization in writing before the first request and keep it for as long as you keep
the results. The scope you give SENTINEL (the target URL, `--scope`, a program file, the
domains on your license) must not be wider than that authorization.

Scanning, probing or testing anything else is prohibited. In most countries it is also a
crime (for example CFAA in the US, TCK 243/244 in Türkiye, the Computer Misuse Act in the UK).

## 2. Bug bounty programs

A program's published policy is the authorization, so it is also the limit:

- Record the program with `sentinel-program add` and update the file when the policy changes.
- Add the program's exclusions and required headers. SENTINEL blocks traffic to excluded hosts
  and sends the headers on every request, but only for what the file contains.
- Respect the program's rate limits and testing restrictions. Set the request rate
  (`--rate-limit` on `sentinel`, `rate_limit` in `config/scanner_config.json` for
  `sentinel-program scan`) and pick profiles to match; SENTINEL cannot read rules that are not
  in the program file.

## 3. The Active tier

- Active testing modules and the third-party tool wrappers run only with a valid Ed25519
  license token issued to you or your organization. The token is an authorization record:
  it names who may run active tests and, if restricted, against which domains.
- Do not share a token issued to you; ask its issuer for your own.
- Apache-2.0 lets you change the code, the license check and the scope lock included. A build
  without them loses the protection they give, and the duties in section 1 stay with you.
- A revoked or expired license stops working on the next check; stop using it before then.

## 4. What SENTINEL is not for

Webshell deployment, data extraction, password cracking, persistence, command and control and
traffic obfuscation are outside the project. Do not extend SENTINEL to do them and distribute
the result under its name.

## 5. Data you collect

Scan results can contain personal data, credentials and internal URLs from the target.

- Results stay on your machine (`output/`) unless you export them. Treat exports as
  confidential material of the system owner.
- External AI reporting is off by default. Turn it on only if the engagement allows sending
  sanitized findings to a third-party provider.
- Handle and delete results according to the engagement terms and the data protection law
  that applies to you (KVKK, GDPR or equivalent).

## 6. Findings

Report what you find to the system owner or through the bug bounty platform, as the
engagement or program specifies. Do not publish findings about a system you do not own before
its owner has had the chance to fix them, unless the engagement terms say otherwise.

## 7. No warranty

SENTINEL is provided as is, without warranty (Apache License 2.0, sections 7 and 8). You are
solely responsible for obtaining and checking authorization and for the consequences of each
scan you run. A finding is evidence to review, not a guarantee; a clean report does not prove
a system is secure.

## 8. Changes

These terms may change between releases. The version in the repository at the release you run
applies, and changes are listed in [CHANGELOG.md](CHANGELOG.md).
