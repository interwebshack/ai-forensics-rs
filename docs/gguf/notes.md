## Description  

> Brought over from the original Python version of AI Forensics

This project is using a maintained Rust `gguf` crate to stay current on format changes, then layering extra checks (alignment, offsets, metadata red-flags, hashes). The Python side is class-based, typed, and has clear exit codes for "pass / warn / fail". 

#### Why this design

* **Format drift coverage:** We rely on a parser that already tracks GGUF versions and typed metadata, then add defensive checks you care about (alignment, offset sanity, long/hostile strings, URL beacons, templating risks). [Docs.rs](https://docs.rs/crate/gguf/latest)  

* **Alignment + offsets:** We verify `general.alignment` and that tensor data starts at aligned offsets and sits within file bounds. This is a real-world failure mode. [Hugging Face](https://huggingface.co/ddh0/Mistral-Large-Instruct-2407-q8_0-q8_0-GGUF/blob/main/gguf.md)[Github.com](https://github.com/ollama/ollama/issues/8456)  

* **Metadata RCE risk:** We flag keys/patterns like `*chat_template*` with Jinja-style braces that previously led to RCE chains in popular stacks. [https://0reg.dev/](https://0reg.dev/blog/from-gguf-model-format-metadata-rce-to-state-of-the-art-nlp-project-rces)  

* **Endianness reality-check:** GGUF historically assumes little-endian; detection isn't embedded, so we do plausibility checks and bail if fields look nonsensical. [Github](https://github.com/ggml-org/llama.cpp/issues/3957?utm_source=chatgpt.com)[Vicki Boykis](https://vickiboykis.com/2024/02/28/gguf-the-long-way-around/)  
