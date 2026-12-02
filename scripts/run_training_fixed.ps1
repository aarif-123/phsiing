$env:SSL_CERT_FILE = (python -c "import certifi; print(certifi.where())")
$env:REQUESTS_CA_BUNDLE = $env:SSL_CERT_FILE
$env:HF_HUB_DISABLE_TELEMETRY = "1"
$env:TRUSTSTORE_DISABLE = "1"

cd 'C:\Users\Mohmmed Aarif\Downloads\agentiSirProject'
python -m training.train_distilbert --data training/newEdudataset/eduphish_prepared.csv --output-dir training/artifacts/text --epochs 3 --batch-size 16 --max-length 256