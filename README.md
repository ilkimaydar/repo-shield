# repo-shield

Security scan and safe defaults for public GitHub repositories. One workflow file turns it on.

## What it checks

| Check | Tool | Scope |
| --- | --- | --- |
| Passwords, keys and tokens | [gitleaks](https://github.com/gitleaks/gitleaks) | every commit on every branch |
| Private data: key files, `.env` files, Drive links, local user paths, your own private words | `shield.py` | current files; every commit too when run locally with `--history` |
| Unsafe GitHub Actions workflows | [zizmor](https://github.com/zizmorcore/zizmor) | all workflow files |
| Dependencies with known vulnerabilities | [osv-scanner](https://github.com/google/osv-scanner) | supported dependency files |

It runs on every push, on every pull request and once a week. A finding fails the check.
Reports name the file, line and rule. They do not print the secret.

## Protect a new project

Run these before the first push. They need Python 3.10 or newer and git.

```
git clone https://github.com/ilkimaydar/repo-shield
python repo-shield/shield.py check path/to/project --history
python repo-shield/shield.py init path/to/project --ref COMMIT_SHA --version v1.0.0
```

`COMMIT_SHA` is the full commit SHA of the release, shown on the
[releases page](https://github.com/ilkimaydar/repo-shield/releases).
Leave out `--history` if the folder is not a git repository yet.

`init` adds four files and never overwrites one that exists:

- `.github/workflows/shield.yml`: calls the scan in this repository
- `.github/dependabot.yml`: weekly updates of pinned actions, seven days after release
- `SECURITY.md`: how to report a problem in private
- `.gitignore`: keeps `.env` files out

## Private words

Some words are private only to you, such as a name or an address. Keep them out of the repository:

- Locally: put them in a file outside the project, one per line, and add `--denylist FILE`.
- On GitHub: save the same lines as an Actions secret named `SHIELD_DENYLIST`.

Pull requests from forks do not receive the secret, so this one check is off for them.

## GitHub settings to turn on

Files cannot set these. Open the repository settings once per project.

- Advanced Security: private vulnerability reporting, dependency graph, Dependabot alerts,
  Dependabot security updates, CodeQL default setup, secret protection, push protection
- Actions, General: require actions to be pinned to a full-length commit SHA; require approval for
  all external contributors; read-only workflow permissions
- Rulesets: on the default branch, restrict deletions and block force pushes
- Account: two-factor authentication or a passkey

## If a secret was pushed

1. Revoke it at the service that issued it. Do this first.
2. Create a new one and store it as an Actions secret or outside the repository.
3. Then clean the files or history. Deleting the line is not enough: copies and old commits remain.

## False positives

- `shield.py`: add `repo-shield: ignore` as a comment on the line. This never hides a private word.
- gitleaks: add `gitleaks:allow` on the line, or the fingerprint to `.gitleaksignore`.

## How the shield protects itself

- Every action is pinned to a commit SHA. Every tool is pinned to a version and a SHA-256 checksum.
- The scan jobs have read-only access and keep no credentials on disk.
- Callers pin a commit of this repository, so a later change here cannot reach them unreviewed.

## Limits

No scan makes a repository impossible to attack. This one lowers the risk of common mistakes.

- It runs after a push. Use `shield.py check` first, and GitHub push protection as the second barrier.
- It finds known patterns. A secret with no recognizable shape can pass.
- Binary files and files over 20 MB are listed as skipped, not scanned, by `shield.py`.
- It does not test how an application behaves. CodeQL and a human review cover part of that.
- It cannot protect an account whose password is stolen.

## License

MIT
