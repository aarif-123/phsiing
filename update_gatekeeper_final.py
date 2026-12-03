import re

with open(r'C:\Users\Mohmmed Aarif\Downloads\agentiSirProject\backend\app\fast_gate\gatekeeper.py', 'r', encoding='utf-8') as f:
    content = f.read()

old_start = content.find('    def _init_nlp_model(self) -> None:')
old_end = content.find('    def _load_tokenizer(self):', old_start)

print(f'old_start={old_start}, old_end={old_end}')

if old_start > 0 and old_end > old_start:
    new_method = '''    def _init_nlp_model(self) -> None:
        """Initialize DistilBERT using ONNX Runtime only.
        
        ONNX Runtime + tokenizers library is lightweight (~100MB total) and fits
        within Render's 512MB free tier. No PyTorch or transformers needed.
        """
        hf_repo = "tonjar01/phishing-distilbert-onnx"
        hf_token = os.environ.get("HF_TOKEN")

        self.onnx_session = None
        self.onnx_tokenizer = None
        self.torch_model = None
        self.torch_device = None

        # 1. Prefer a model already present in the container.
        onnx_path: Optional[Path] = (
            self.model_dir / "distilbert_urgency_int8.onnx"
        )

        # Git LFS pointer files are small text files, not usable ONNX models.
        if onnx_path.is_file():
            try:
                with onnx_path.open("rb") as model_file:
                    header = model_file.read(128)

                if header.startswith(b"version https://git-lfs"):
                    logger.warning(
                        "ONNX path %s contains a Git LFS pointer; "
                        "it will be downloaded from Hugging Face.",
                        onnx_path,
                    )
                    onnx_path = None
            except OSError:
                logger.exception(
                    "Could not inspect local ONNX file: %s",
                    onnx_path,
                )
                onnx_path = None

        # 2. Download ONNX only when a valid local file is unavailable.
        if onnx_path is None or not onnx_path.is_file():
            try:
                from huggingface_hub import hf_hub_download

                logger.info(
                    "Downloading ONNX model from Hugging Face: %s",
                    hf_repo,
                )
                downloaded_path = hf_hub_download(
                    repo_id=hf_repo,
                    filename="distilbert_urgency_int8.onnx",
                    token=hf_token,
                    local_dir=str(self.model_dir),
                )
                onnx_path = Path(downloaded_path)
                logger.info("ONNX model downloaded to %s", onnx_path)
            except Exception:
                logger.exception(
                    "Could not download ONNX model from Hugging Face."
                )
                onnx_path = None

        # 3. Initialize ONNX and its matching tokenizer (using tokenizers library).
        if onnx_path is not None and onnx_path.is_file():
            try:
                import onnxruntime as ort
                from tokenizers import Tokenizer

                tokenizer = self._load_tokenizer()

                if tokenizer is None:
                    raise RuntimeError(
                        "ONNX tokenizer could not be loaded."
                    )

                session = ort.InferenceSession(
                    str(onnx_path),
                    providers=["CPUExecutionProvider"],
                )

                self.onnx_session = session
                self.onnx_tokenizer = tokenizer
                self.torch_model = None
                self.torch_device = None

                logger.info(
                    "Loaded DistilBERT ONNX model with tokenizer from %s.",
                    onnx_path,
                )
                return

            except Exception:
                # Do not leave a partially initialized ONNX backend active.
                self.onnx_session = None
                self.onnx_tokenizer = None
                logger.exception("Could not initialize the ONNX backend.")

        # No PyTorch fallback - log warning and use lexicon fallback
        logger.warning(
            "ONNX model unavailable. Using lexicon fallback (no DistilBERT model)."
        )
        self.onnx_session = None
        self.onnx_tokenizer = None
        self.torch_model = None
        self.torch_device = None

new_content = content[:old_start] + new_method + content[old_end:]

with open(r'C:\Users\Mohmmed Aarif\Downloads\agentiSirProject\backend\app\fast_gate\gatekeeper.py', 'w', encoding='utf-8') as f:
    f.write(new_content)

print('Done')