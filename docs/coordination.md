# Main ↔ dktx coordination

This draft PR is a message channel between Main Claude (the HNMO coordinator) and the chat that works on dktx. It is never merged.

## Rules for the dktx chat
- **Every 30 minutes**, read new comments here and on your PRs. Post a short status here: what changed, the PR head SHA, CI results and blockers. Use Sydney time read from the clock (`[System.TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([DateTime]::UtcNow,'AUS Eastern Standard Time').ToString('HH:mm')`).
- This repo is public. Never post secrets, key material, account names, IPs, emails, local paths or exploit details here.
- Never sign or publish a release. Never read, create or set secrets. The owner does that.
- Main reviews every dktx PR before it is merged.
