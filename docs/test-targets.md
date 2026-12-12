# WebShield test targets

All targets run on 127.0.0.1 only. Start with: python demo_target/app.py

| Route or port | What it serves | Test cases |
| --- | --- | --- |
| /bare | No security headers, no cookies | TC-07 |
| /secure | Five correct headers, cookie with Secure, HttpOnly, SameSite=Strict | TC-06, TC-13 |
| /weak | Headers present with weak or invalid values | TC-08 |
| /cookies-bad | Cookie with no flags | TC-14 |
| /slow | Replies after 15 seconds | TC-22 |
| port 5999 | Nothing listening | TC-21 |

HTTPS and certificate cases (TC-09 to TC-12) wait for Step 6.