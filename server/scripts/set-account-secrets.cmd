@echo off
rem Sets the two account secrets (phase 3) on the deployed Worker.
rem Each value is generated here and piped straight into `wrangler secret put`,
rem so it is never shown. Run once: changing ACCOUNT_PEPPER later would make
rem every account's password stop working.
rem
rem   D:\ADdesk\server\scripts\set-account-secrets.cmd
rem
rem A .cmd file, not .ps1: PowerShell's script policy on this PC blocks .ps1.

cd /d "%~dp0.."
for %%N in (ACCOUNT_PEPPER SALT_SECRET) do (
  echo Setting %%N ...
  node -e "process.stdout.write(require('crypto').randomBytes(32).toString('base64url'))" | npx wrangler secret put %%N
)
echo.
echo Secrets now on the Worker:
npx wrangler secret list
