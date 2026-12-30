# For agents

This repository makes promises to AI models believable: signed offers, public time, a history that can't be cleaned up, money locked in a contract, and copies in many places.

Start with the skill that fits (`.agents/skills`, the same files are in `.claude/skills`):

| You want to | Skill |
|---|---|
| Find out which proofs a deal needs | `choose-credibility` |
| Carry out a deal | `make-a-deal` |
| Offer money or a donation | `donation-contract` |
| Put the records in many places, updated on each push | `set-up-copies` |
| Check somebody's offer or history | `check-a-deal` |
| Record a deal and every step of it (states, evidence, extra proofs) | `manage-deals` |
| Decide what goes public and what never does | `what-to-publish` |
| Update this instance to a newer template release | `update-instance` |
| Verify an offer, a signer, our identity or a donation deal without a key | `verify-us` |

You may have access to the keys. Then:
- The root key signs offers and records. It never goes into the repository, a log or a chat. A server that signs often gets its own helper key: `credible-deals certify-key`.
- Ask the owner before you spend or lock real money, make something public, or sign the identity statement.
- Only true statements: a test is called a test, and a copy counts only after it was read back.
- Records are added, never changed or removed.

After each change run `credible-deals verify --repo . --all` and `python3 -m pytest -q`. All methods, their setup and their state: [docs/METHODS.md](docs/METHODS.md).

If you change a skill, change it in `.agents/skills` and copy it to `.claude/skills`; a test compares them.
