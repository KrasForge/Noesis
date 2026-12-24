# noesis-embeddings-v1

Sentence embeddings for other systems of the same owner, for example Modulo's semantic search and Daily Briefing.

`POST /api/v1/embeddings` with an API key that has the permission `embeddings:create`:

```json
{"texts": ["Der Zug ist verspätet", "The train is late"]}
```

At most 400 texts of at most 2000 characters each. The answer:

```json
{"contract": "noesis-embeddings-v1", "model": "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
 "kind": "semantic", "dimensions": 384, "vectors": ["<base64, little-endian float32>", "…"]}
```

- Vectors have length 1 and the order of the texts. Vectors of different models cannot be compared, so callers
  store `model` with them.
- `kind` is `semantic`, or `lexical` when the provider only compares words (`hashing`).
- Texts and vectors are not stored or logged.
- Only models in the Noesis process are used. A provider that sends text to another company is refused.

| Status | `detail.code` | Meaning |
|---|---|---|
| 403 | `embeddings_denied` | no API key, or one without `embeddings:create` |
| 422 | | too many texts, too long texts or none |
| 503 | `embeddings_unavailable` | the model cannot be loaded or failed |
| 503 | `embeddings_provider_not_local` | the configured provider is not a local one |

Settings: `NOESIS_EMBEDDINGS_API_PROVIDER` (`local`, `e5`, `bge-m3` or `hashing`; default `local`) and
`NOESIS_EMBEDDINGS_API_MODEL` (default as above). They are separate from `EMBEDDING_PROVIDER`, which the
corpus uses.
