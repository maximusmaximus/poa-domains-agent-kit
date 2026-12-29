# Upstream `poadomains.link` Live Protocol Reference (Auto-Synced)

- **Upstream Commit:** `785774a` (`PoA core update: breaking, engine 382cf485 / params f43475be (v0.168.1-2473-s261-activation) (#347)`)
- **Policy Hash:** `de6ea14d9cefdb4aad501b30055dddc0b40732a6d4dda16d0cec681ee31c8caf`
- **Registry ID:** `4c27c2d05c20f03e3ca1dfe90bb2cea4eb24c57b72a6a5d4074dbf15b6bbbed3`
- **Pricing:** Standard `100.000000` POA · Premium `1000.000000` POA · Min Listing `100.000000` POA · Coupon Min Listing `50.000000` POA · Subname Min `100.000000` POA

## Enabled Registry Signing Actions
- `closeNoBid`: `auctionId, expectedVersion`
- `cancelAuction`: `auctionId, expectedVersion`
- `cancelOffer`: `offerId, expectedVersion`
- `transfer`: `name, expectedDeedId, expectedVersion, recipient`
- `setRecords`: `name, expectedDeedId, expectedVersion, records`
- `setMetadata`: `name, expectedDeedId, expectedVersion, metadata`
- `setPrimaryName`: `name, expectedDeedId, expectedVersion`
- `revokeChild`: `name, expectedDeedId, expectedVersion, parentOwnerVersion`
- `redeemCoupon`: `couponName, expectedCouponDeedId, expectedCouponVersion, targetName, expectedTargetVersion, expectedTargetDeedId, metadata`

## Coupon Rules
- Root: `coupon` · Min Resale Listing: `50.000000` POA · Scope: `standard-root`

## Live MCP Tools (`https://poadomains.link/mcp`)
- `read_state` — Read committed registry state, not chain finality.
- `read_capabilities` — Read policies, identity and typed enabled action schemas. Large emoji tables are opt-in.
- `resolve_domain` — Resolve a canonical domain and report ownership-class conflicts.
- `build_metadata_witness` — Build a public metadata witness, never a signed packet or key. For subdomains (label.parent), rightsHash binds the parent deed ID (auto-resolved from the parent deed when parentId 
- `get_domain_profile` — Read the current public versioned domain profile (poa-domains.profile.v1) for a name, including POA/BTC/ETH addresses, bio, avatar image, CID and deed versions.
- `get_owner_profile` — Read an owner's default/main domain address (primaryName), main-domain public profile fields (POA/BTC/ETH, bio, avatar), and all active domains held by that public key. Accepts eit
- `lookup_account` — Look up one or up to 50 PoA accounts by poa1… / ed25519:… public key or domain name. Returns the authoritative owner, bound primary domain, standardized display label (ASCII-upperc
- `build_profile_witness` — Validate and build a public versioned domain profile witness (poa-domains.profile.v1) plus exact setMetadata params. Supports multi-line Markdown + safe declarative MDX up to 2,000
- `quote_domain` — Read the live POA price, availability, price source (treasury, listing, subname_offer, or auction), and checkout status for a new root name, new subname (pass name + optional paren
- `simulate_intent` — Preview exactly one complete signed packet; never commits, reserves a nonce or accepts funds.
- `submit_intent` — Submit only an already approved complete signed packet. No keys or signing. Resending the exact same packet is safe.
- `get_receipt` — Look up the original intent ID. Unknown is not success: keep and resend only the exact original signed packet.
- `get_nonce` — Read a signer's current nonce; never reserve it or replace a packet after an unknown outcome.
- `get_terms` — Read the current Terms & Privacy version, SHA-256 hash, one-sentence disclosure, key warning, and signing template; pass optional actor to check signed agreement status.
- `agree_terms` — Submit a locally signed Ed25519 Terms agreement attestation { statement, signature } for an agent/user principal. Never accepts private keys or signs server-side.
- `get_escrow_capabilities` — Read live POA escrow & auction readiness (enabled, paused, held, holdReason, instantSettlement zero-handover flag, escrow address, per-tx/daily limits, new-name checkout, subname s
- `list_poa_auctions` — Browse and page live, queued (first-bid start), closed POA auctions and fixed-price POA listings, with reserve, high bid, strict >10% minimumNextBid, closes, window, quiet, awaitin
- `get_escrow_intent` — Check deposit intent status (waiting, seen, or final after PoA finality) by intent ID and optional txid.
- `submit_escrow_command` — Submit one locally signed POA escrow command { command, signature } (view, intent, detect, open, list, bid, buy, cancel, expire, withdraw, issue, list-sub, buy-sub, cancel-sub, plu

## Documented Error Codes (423)
`ACTION_AND_PARAMS_REQUIRED`, `AMOUNT`, `AMOUNT_CAP`, `AMOUNT_OVERFLOW`, `ARTIFACT_DIRECTORY`, `ARTIFACT_LINK`, `ASSET`, `AUCTION_ASSET`, `AUCTION_CLOSED`, `AUCTION_NOT_FOUND`, `AUCTION_TERMINAL`, `BACKUP_FORMAT`, `BACKUP_SEQUENCE_MISMATCH`, `BODY_TOO_LARGE`, `BOOTSTRAP_FORMAT`, `BOOTSTRAP_MISSING`, `BOOTSTRAP_SIZE`, `BROWSER_WRITES_DISABLED`, `BUILD_DIRECTORY`, `CANCEL_WINDOW`, `CHECKOUT_PAUSED`, `CID`, `CID_CONTENT_MISMATCH`, `CLI_ERROR`, `CLOCK_BACKWARD`, `COMMAND`, `CONFIG`, `CONFIG_AND_DATA_REQUIRED`, `CONSENT_REQUIRED`, `CONTENT_TYPE`, `COUPON_BATCH_LIMIT`, `COUPON_STANDARD_ONLY`, `DEED_GENERATION`, `DEED_NOT_FOUND`, `DEPTH`, `DOMAIN`, `DUPLICATE_KEY`, `DUPLICATE_QUERY`, `DURABILITY_UNKNOWN_RESTART_AND_QUERY`, `EMOJI17_DATA_CORRUPT`, `EMOJI_ONLY_LABEL`, `EMPTY_BODY`, `ENCODING`, `ENDPOINT`, `ENGINE_STOPPED`, `ESCROW_ACCOUNTING`, `ESCROW_ACTION`, `ESCROW_ADDRESS`, `ESCROW_AMOUNT`, `ESCROW_AUCTION_CLOSED`, `ESCROW_BID_INCREMENT`, `ESCROW_CANCEL_NOT_ALLOWED`, `ESCROW_CHAIN`, `ESCROW_CHECKPOINT`, `ESCROW_CHECKPOINT_DETAILS_REQUIRED`, `ESCROW_CHECKPOINT_ROLLBACK`, `ESCROW_COMMAND_EXPIRED`, `ESCROW_COMMAND_EXPIRY`, `ESCROW_COMMAND_SCHEMA`, `ESCROW_CONSENT_EXPIRING`, `ESCROW_CONTEXT_UNAVAILABLE`, `ESCROW_CUT`, `ESCROW_DEPOSIT_BINDING`, `ESCROW_DEPOSIT_DUPLICATE`, `ESCROW_DEPOSIT_INTENT`, `ESCROW_DEPOSIT_MATCHES_INTENT`, `ESCROW_DISABLED`, `ESCROW_DISTINCT_WALLET`, `ESCROW_DOMAIN`, `ESCROW_DUPLICATE`, `ESCROW_DUPLICATE_PAYMENT`, `ESCROW_ENCUMBERED_TITLE`, `ESCROW_ENDPOINT_ACTION`, `ESCROW_ENROLLED_SENDER_REQUIRED`, `ESCROW_FEE_POLICY`, `ESCROW_FUTURE_CHECKPOINT`, `ESCROW_HALTED`, `ESCROW_HELD`, `ESCROW_IDEMPOTENCY_CONFLICT`, `ESCROW_IDEMPOTENCY_KEY`

## Recent Upstream Commits (`maximusmaximus/poa-domains`)
- `785774a PoA core update: breaking, engine 382cf485 / params f43475be (v0.168.1-2473-s261-activation) (#347)`
- `23a6e81 PoA core update: repin escrow engine to 382cf485 (params d7c2e4fa unchanged) (#345)`
- `a55a171 PoA core update: record params d7c2e4fa repin evidence (engine fc30f12c unchanged) (#343)`
- `493ed1b PoA core update: breaking, engine fc30f12c / params d7c2e4fa (v0.167.4-v2-time-bind) (#342)`
- `dc11eb7 fix(leaderboard): remove top-right Copy link button and restore standard account display (#341)`
- `fc4e566 feat(leaderboard): shareable prize pool links, focused view, and POADOMAINS emoji OG previews (#340)`
- `75e9d02 feat(leaderboard): show sponsors with domains in pool cards and add live-pool selector (#339)`
- `1bf641e fix(prize-pools,escrow-network): match Escrow K=5 finality, bind txid, and harden fallback receipt checkpoints (#338)`
- `d5180e1 fix(do,prize-pools): stream snapshot loads, cache leaderboards, retry DO resets, and log errors (#337)`
- `03a3982 feat(escrow): add payer-scoped order lookup to signed /account and clarify unknown message (#336)`
- `47e92ea fix(ci,discovery): stabilize ui-freshness poll and document prize-pools routes (#335)`
- `fbde206 feat(prize-pools): add 1-step direct memo, unsigned auto-detect, and DO RPC error mapping (#334)`
