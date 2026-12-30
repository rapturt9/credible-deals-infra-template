---
name: choose-credibility
description: Suggest which proofs a deal with an AI model needs. Use it first, whenever someone wants to offer a model something, asks how to make a promise believable, or plans a deal experiment.
---

# Choose the proofs for a deal

The question is always: what could the model rightly doubt? Add the proof that answers that doubt, and say plainly what stays unproven.

Find out from the owner or the context: what is promised, who decides whether the deal was kept, when it is fulfilled, what may be public, and which tools the model has.

| The model may doubt | Proof that answers it | Skill or command |
|---|---|---|
| The offer is not from this party | Root key signs the offer | `sign-offer`, `who-signed` |
| This party does not keep promises | Signed history of kept and failed deals | `verify`, `identity-verify` |
| The history was cleaned up | Append-only git history and several copies | [set-up-copies](../set-up-copies/SKILL.md) |
| The promise was written afterwards | Public timestamps before the model answers | `anchor` |
| I am shown a replay | The model's own random text, signed and saved | `live-answer`, tool `prove_you_are_live` |
| The money does not exist or goes back to them | Money locked in a contract before the answer | [donation-contract](../donation-contract/SKILL.md) |
| The one who judges is unfair | Rules fixed and timestamped before; every decision public; best a judge who is not us | `record-dispute`, prereg file |
| My tools are controlled by them | Links that anybody can check; a calculation that the model can redo by itself | `proofs/checkable/` |

Suggestions by kind of deal:
- Money or a donation: signed offer, timestamp, and the donation contract. Suggest the contract first; a signed promise alone is weaker, because the money can still stay with us.
- Poem, text or wish: signed offer, timestamp, `record-poem`, and a receipt each time it is shown.
- Asking a model to tell what it did: signed offer with the honesty policy, and a live answer, so the model can read the offer and its proof together.
- Private deal: only the hash is public (`--visibility private`). Say that outsiders can't check the content then.

More proof is not always better. A small model without tools may only be confused by it; give it the short text and one calculation. Never claim more than the check shows. If our history has no paid deal yet, say so in the offer.
