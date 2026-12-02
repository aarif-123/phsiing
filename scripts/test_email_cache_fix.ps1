# Test 1: First scan with phishing email content
$body1 = '{"url": "http://aicte-scholarship-kyc.top/verify", "email_content": "URGENT: Verify your scholarship KYC or your funds will be cancelled within 24 hours. Please provide your Aadhaar and PAN details.", "email_subject": "AICTE KYC Expiration Warning", "source": "SOC_DASHBOARD"}'
Write-Host "=== Test 1: Phishing email ==="
$r1 = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/v1/scan/email' -Method POST -ContentType 'application/json' -Body $body1 -UseBasicParsing
Write-Host "Verdict: $($r1.Content | ConvertFrom-Json).verdict"
Write-Host "Cached: $($r1.Content | ConvertFrom-Json).cached"
Write-Host "Layer: $($r1.Content | ConvertFrom-Json).layer_reached"

# Test 2: Second scan with SAME URL but DIFFERENT (benign) email content
$body2 = '{"url": "http://aicte-scholarship-kyc.top/verify", "email_content": "Hello, this is a normal email about your scholarship application status.", "email_subject": "Scholarship Application Update", "source": "SOC_DASHBOARD"}'
Write-Host "`n=== Test 2: Benign email (same URL) ==="
$r2 = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/v1/scan/email' -Method POST -ContentType 'application/json' -Body $body2 -UseBasicParsing
Write-Host "Verdict: $($r2.Content | ConvertFrom-Json).verdict"
Write-Host "Cached: $($r2.Content | ConvertFrom-Json).cached"
Write-Host "Layer: $($r2.Content | ConvertFrom-Json).layer_reached"

# Test 3: Third scan with same URL but NO email content (should use URL-only cache)
$body3 = '{"url": "http://aicte-scholarship-kyc.top/verify", "source": "SOC_DASHBOARD"}'
Write-Host "`n=== Test 3: No email content (URL only) ==="
$r3 = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/v1/scan/email' -Method POST -ContentType 'application/json' -Body $body3 -UseBasicParsing
Write-Host "Verdict: $($r3.Content | ConvertFrom-Json).verdict"
Write-Host "Cached: $($r3.Content | ConvertFrom-Json).cached"
Write-Host "Layer: $($r3.Content | ConvertFrom-Json).layer_reached"

# Test 4: Scan a benign URL with no email
$body4 = '{"url": "https://www.aicte-india.org", "source": "SOC_DASHBOARD"}'
Write-Host "`n=== Test 4: Benign URL (aicte-india.org) ==="
$r4 = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/v1/scan/email' -Method POST -ContentType 'application/json' -Body $body4 -UseBasicParsing
Write-Host "Verdict: $($r4.Content | ConvertFrom-Json).verdict"
Write-Host "Cached: $($r4.Content | ConvertFrom-Json).cached"
Write-Host "Layer: $($r4.Content | ConvertFrom-Json).layer_reached"