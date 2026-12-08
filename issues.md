# Anthropic Claude Fable 5.2 Review (2026-10-06)

This file contains issues raised by a one-pass review of the specification and implementation files, excluding the test files.  It is intended as a TODO file, where items will be deleted outright as they are resolved.

## Blocking issues

1. **Refresh defeats logout (spec §3.7 + §3.4 + §6).** Revocation compares `issued_at > logout_at`, but refresh mints a new `issued_at`.
   - The user logs out at T. A node with a cached user record (60 s allowed, 5 min in distributed setups) still accepts an older token at T+10.
   - If that token is stale, the node re-issues one with `issued_at = T+10 > logout_at`. That token survives the logout permanently and can be refreshed forever.
   - No attacker is needed: a background tab on another device does this. Without caching, a slow request straddling the logout does the same.
   - Fix: add an immutable `auth_at` field (original login time), carried through refreshes and compared against `logout_at`. This also gives you an absolute session lifetime, which is currently missing. A weaker fix is to refresh only against an uncached authoritative read.

2. **Perl accepts non-integer IDs silently.** `user_id => ""` or `"abc"` passes the `< 0` check and encodes as `G`, producing a validly signed token for user 0. `"12abc"` becomes 12 and `1.5` becomes 1; the same applies to `admin_id`, `expires`, `now` and `rand`. With DBI and CGI strings in a legacy codebase, this is a realistic failure. Fix: croak unless the value matches `/\A(?:0|[1-9][0-9]{0,18})\z/`.

3. **Admin impersonation is underspecified.**
   - The spec says to check `user.admin_logout_at` (the impersonated user). The OCaml `.mli` implies fetching the admin's record and using "their logout timestamps". Two teams will implement this differently.
   - Under either reading, nothing requires checking that the admin is still active, still privileged, or hasn't logged out. With refresh, a dismissed admin keeps the impersonation session indefinitely.

4. **Key rotation has no distribution protocol (§2.4).** If one process starts signing with the new key before another has loaded it, valid tokens are rejected. With separate Perl and OCaml fleets, this will happen. Fix: publish the next key ahead of activation and have verifiers accept next, today and yesterday.

## Interop gaps between Perl and OCaml

5. **Integer range.** The spec says uint64. Perl encodes and decodes up to 2⁶⁴−1, while OCaml rejects anything at or above 2⁶². Set the cap in the spec (2⁶²−1, or 2⁵³−1 if a JavaScript implementation is ever likely) and enforce it in Perl's encode.

6. **Salt encoding is unspecified.** A non-ASCII `salt`, `action` or `form_id` can hash differently in the two languages, depending on whether the Perl string is decoded, and wide characters make `Digest::SHA` croak. Restrict these to printable ASCII in the spec and enforce it.

7. **No version marker.** Any format change, such as `auth_at`, is hard to roll out once tokens are live. Adding one is cheap now.

## Should fix

8. **Same-second rule.** Because the comparison is strict, a session issued in the same second as `logout_at` is dead on arrival. That affects login right after logout and password change while staying logged in. The spec's `now + 1` trick appears only in §4.5. Generalize it to `issued_at = max(now, logout_at + 1)`.

9. **Clock skew.** The 5-second future allowance means a node running fast can issue tokens that survive a logout that happens just afterwards.

10. **Link validation invites non-atomic use.** `Link.validate` takes a `last_nonce_at` read earlier, and the `.mli` and POD describe fetch-then-validate. That contradicts §4.6 and is a check-then-use race. The docs should say this check is advisory and the conditional `UPDATE` is the real one.
    - One `last_nonce_at` covers all actions, so consuming a verify-email link kills an outstanding password-reset link. Document this.
    - The columns must be `NOT NULL DEFAULT 0`, or the example SQL breaks on NULL.

11. **CSRF gaps.**
    - Tokens bind to the user, not the session, so they survive logout for 24–48 hours.
    - The spec doesn't say what `user_id` to use for anonymous forms such as login. A shared constant gives no protection there.
    - `rand` is never checked, and its uint32 range isn't enforced on validate. It is harmless, but the spec should say it is only there to vary the token.

## Documentation and minor errors

- **RFC 2104 claim (§2.5, §7):** half of SHA-224's output is 112 bits, so the 96-bit CSRF truncation does not meet the "at least half the hash length" guidance cited. It is fine in practice, but the citation is wrong.
- **OCaml docs:** the `.mli` and README mention `Error Int_overflow`, but errors are strings. The CSRF doc refers to `{!decode}`, which doesn't exist.
- **Perl return values:**
  - `return;` yields an empty list in list context, which breaks callers that build hashes from results.
  - `$errstr` is never cleared on success.
  - `Session::validate` returns 0 for "valid but stale", so `if (validate(...))` rejects stale sessions.
- **OCaml `Random.self_init ()`:** it reseeds the host application's global PRNG at module load. Use a private `Random.State`.
- **Error strings:** they differ in edge cases (for example, a 17-character string starting with `G`), and Perl lacks OCaml's `issued_off` overflow guard. Both are harmless because the signature is checked first.
