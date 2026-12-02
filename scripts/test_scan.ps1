$body = '{"url": "https://www.aicte-india.org"}'
Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/v1/scan/url' -Method POST -ContentType 'application/json' -Body $body -UseBasicParsing