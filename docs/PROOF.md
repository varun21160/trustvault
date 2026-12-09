# TrustVault Verification & Proof

This document records visual proof of TrustVault's core security guarantees on the live deployment.

## 1. Wrong User Gets 404 (G1)
_Screenshot: ordinary user requesting another user's document UUID receives 404._

![Wrong user 404 placeholder](screenshots/g1_404.png)

## 2. View-Only User Refused on Download (G3)
_Screenshot: user with `view` grant can open `/view` but receives 404 on `/download`._

![View-only refused on download placeholder](screenshots/g3_view_only.png)

## 3. Revoke Takes Effect Immediately (G2)
_Screenshot: after owner clicks Revoke, the recipient's previously working link immediately returns 404._

![Immediate revoke placeholder](screenshots/g2_revoke.png)

## 4. Blocked `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_log` (G5)
_Screenshot: PostgreSQL triggers / restricted `trustvault_app` role rejecting `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_log`._

![Blocked audit_log modifications placeholder](screenshots/g5_db_triggers.png)

## 5. `/audit/verify` Valid (G5)
_Screenshot: admin `/audit/verify` page showing `VALID`, total entries checked, and latest `entry_hash`._

![Audit verify valid placeholder](screenshots/g5_verify_valid.png)

## 6. Offline Verifier Output (G5)
_Screenshot: terminal output of `python scripts/verify_audit_export.py audit_export.jsonl` printing `OK`._

![Offline verifier output placeholder](screenshots/g5_offline_verifier.png)
