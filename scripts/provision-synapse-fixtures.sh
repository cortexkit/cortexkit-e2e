#!/usr/bin/env bash
set -euo pipefail

: "${CKE2E_ARTIFACT_CACHE:?CKE2E_ARTIFACT_CACHE must be set}"

tokenizer_sha="da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0"
onnx_revision="5f1b8cd78bc4fb444dd171e59b18f3a3af89a079"
decode_sha="9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031"
decode_revision="23749fefcc72300e3a2ad315e1317431b06b590a"
tokenizer_dir="$CKE2E_ARTIFACT_CACHE/synapse/minilm-tokenizer/$tokenizer_sha"
decode_dir="$CKE2E_ARTIFACT_CACHE/synapse/qwen3-decode-gguf/$decode_sha"

provision() {
  local url="$1"
  local destination="$2"
  local expected="$3"
  local download="${destination}.download"
  local sidecar="${destination}.sha256"
  local sidecar_tmp="${sidecar}.publish.$$"
  mkdir -p "$(dirname "$destination")"
  if [ -f "$destination" ] && ! printf '%s  %s\n' "$expected" "$destination" | sha256sum --check --strict -; then
    rm -f "$destination" "$sidecar"
  fi
  if [ ! -f "$destination" ]; then
    rm -f "$download"
    curl --fail --location --retry 5 --retry-all-errors "$url" --output "$download"
    mv -f "$download" "$destination"
  fi
  printf '%s  %s\n' "$expected" "$destination" | sha256sum --check --strict -
  rm -f "$sidecar_tmp"
  printf 'sha256:%s\n' "$expected" > "$sidecar_tmp"
  chmod 0444 "$sidecar_tmp"
  mv -f "$sidecar_tmp" "$sidecar"
  chmod 0444 "$destination"
}

provision \
  "https://huggingface.co/Qdrant/all-MiniLM-L6-v2-onnx/resolve/$onnx_revision/tokenizer.json" \
  "$tokenizer_dir/tokenizer.json" \
  "$tokenizer_sha"
provision \
  "https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/$decode_revision/Qwen3-0.6B-Q8_0.gguf" \
  "$decode_dir/Qwen3-0.6B-Q8_0.gguf" \
  "$decode_sha"
