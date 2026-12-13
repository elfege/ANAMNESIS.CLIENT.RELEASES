Anamnesis memory client

This client keeps your private memory keys in the trusted tool runtime that you authorize. That can be an AI tool's remote execution environment; it does not require a background service on your PC. Account authorization and private memory-device custody are separate. Neither belongs in conversation text or tool results.

Install a reviewed release

Use Python 3.12 or newer. Download the reviewed client wheel and SHA256SUMS from the independent release-only repository, https://github.com/elfege/ANAMNESIS.CLIENT.RELEASES/releases . Verify that release's source revision and wheel SHA256 against its immutable release record. A checksum served beside a download by anamnesis.chat alone is not independent verification. Version 0.3.0 is the existing published client. This source candidate, 0.3.2, adds recovery-word confirmation after setup and keeps a profile saved under an earlier release; it needs its own governed publication before installation from a release. Do not overwrite an older client version with different bytes.

Linux/macOS terminal:
  python3 -m venv anamnesis-client
  anamnesis-client/bin/python -m pip install ./anamnesis_chat_client-0.3.2-py3-none-any.whl
  anamnesis-client/bin/anamnesis-memory release-info

Windows PowerShell:
  py -3.12 -m venv anamnesis-client
  .\anamnesis-client\Scripts\python.exe -m pip install .\anamnesis_chat_client-0.3.2-py3-none-any.whl
  .\anamnesis-client\Scripts\anamnesis-memory.exe release-info

The command examples below use anamnesis-memory; use its full path from the environment above. These are Python client instructions, not a claim of qualified native installers or every desktop keyring.

Connect your account

Browser approval, when enabled by the service:

  anamnesis-memory connect --username YOUR_NAME --browser --client-id REGISTERED_RUNTIME_ID

The tool runtime runs that command. It returns only an approval link, a short user code and an expiry. The human signs into Anamnesis in the browser, checks the requesting tool and permissions, types the remaining code characters and explicitly approves with an authenticator or recovery code. The tool then runs:

  anamnesis-memory finish-browser-sign-in

This makes one bounded poll; if approval is pending, honor retry_after before retrying. Access and rotating refresh credentials go directly into private runtime custody, not the returned result. The client validates the authorized account and any existing pinned tenant before promoting a new connection, then refreshes access privately as needed. Disconnect with anamnesis-memory disconnect-browser. It revokes access while preserving memory-device custody.

The service publishes supported runtime client identifiers in its memory instructions. Do not invent one. This is the application's device-authorization JSON profile, not an MCP server or a universal OAuth callback. A chat that only fetches web pages cannot perform encrypted memory operations. An ephemeral runtime without its previous private device custody still needs explicit secure pairing or recovery: browser login alone does not recover memory keys. Do not print a recovery phrase into a conversation or automatically confirm one on the human's behalf. Browser credential transactions use one private lock file per runtime custody store, serializing complete refresh/read/write operations across processes. All callers sharing an external vault must also share that lock path.

The manually managed access-key connection remains available:

  anamnesis-memory connect --username YOUR_NAME

Paste the access key you already created when prompted. It needs Connect a device, Save new memories and Recall saved memories permissions (developer scope names: memory:enrol, memory:append, memory:read). The command reads the key privately from standard input; it never belongs in the command line, URL or chat. Connect uses https://anamnesis.chat and only the measurements built into this authenticated package. A changed runtime measurement is refused. Existing saved configuration and custody are never silently replaced.

For your first device only:
  anamnesis-memory enrol

Write down the 24-word recovery phrase offline. The client asks you to confirm it and never saves it. Keep it: a new device or lost local keys may need recovery. Do not re-enroll to troubleshoot existing memory. After an interrupted first enrollment use resume-enrolment with the same phrase. The website never generates or holds your device secret.

On an enrolled device, run `anamnesis-memory set-memory-label` to choose a private name for your memory. Enter 1 to 32 letters, numbers or spaces at the prompt. The command reads your current label over the attested connection and asks for the new one privately. Repeating the command lets you change it. The Python SDK exposes `memory_label()` and `set_memory_label(label, previous=...)` through the same device connection. Existing memories have no label until you choose one.

For connector qualification, an enrolled device with confirmed recovery words and a private memory label can run `anamnesis-memory review-hosted-request`. Type the code from the browser where you chose Connect. The device shows the private memory label, registered provider and destination, permissions, request age and proposed expiry. Selecting permissions and confirming records your choice in the protected device registry. Provider access is still inactive at this stage. The SDK exposes the same interaction through `review_hosted_request(code, choose=...)`; the callback can dismiss it or return a scope subset and an expiry within the displayed limit.

An issuer with an enrolled independent revocation authority and account step-up key supports `anamnesis-memory approve-hosted-request`. Enter the code from your own web chat, select the permissions, then complete account verification in the browser. The device signs that request and its expiry. The provider finishes the connection in the browser where it began. Use `list-hosted-grants` to see its status and the last hour of use, and `revoke-hosted-grant GRANT_ID` to disconnect it. A failed credential rotation may require reconnecting. Revoking rotates the memory secret, so other connected web chats need a fresh connection as well.

Private setup in a remote tool

The independently distributed client includes a private browser interface for tool providers. A host that offers it must isolate the client process and custody from the chat's model, give the person their own authenticated HTTPS session, and protect the request and response bodies from logs and telemetry. A provider's ordinary text/output panel is unsuitable for displaying recovery words. The Anamnesis account website handles account sign-in and consent. The tool's private page handles the one-time device setup. Users write down the words, then re-enter them on the private page. The provider can keep this device across conversations.

A provider mounts `anamnesis_chat_client.private_setup.PrivateSetupApplication(client, deployment)` behind its authenticated private browser route. Construct `PrivateRuntimePolicy` from the trusted host configuration and bind it to the account username, tenant ID, runtime and human owner. The hosting middleware passes a `RuntimeHumanPrincipal` through the internal WSGI environment under `PRINCIPAL_ENV` after authenticating the browser session. It must derive that principal independently of chat messages and incoming headers. Deliver the private route to the person through the provider's authenticated browser. The module opens no network listener and supplies no provider identity service.

To connect a new private runtime to memory already in use, first authorize its account connection. In the new runtime:

  anamnesis-memory request-pairing

The result carries the public signed request and its fingerprint. Pass that request to the enrolled runtime, which mounts the same application with `pairing_request=request` for this approval. Bind the route instance to the same authenticated owner throughout the browser interaction. The person compares the fingerprint with the one displayed by the new tool and confirms. Then, in the new runtime:

  anamnesis-memory finish-pairing

The new device verifies the encrypted response and checks its enrollment before using the memory. Each runtime keeps its own device keys. The pairing request contains public data only. If the tool cannot offer private custody, authenticated browser interaction or a way to pass the public request to an enrolled runtime, report which capability is missing.

Save, recall and recover originals

  anamnesis-memory save "Remember the decision about the elephant logo."
  anamnesis-memory recall "Which logo did we choose?"
  anamnesis-memory continue
  anamnesis-memory raw RECORD_ID

The save answer contains record IDs. To save private or long text, pipe standard input instead of putting it in command history. The Python library also accepts client.save(raw_content=EXACT_TEXT, source=SOURCE); that is the same encrypted, metered content, not an unmetered upload.

Complete Claude Code conversation import:
  anamnesis-memory import-claude-code PATH_TO_SESSION.jsonl
  anamnesis-memory export-claude-code SESSION_ID restored-conversation.jsonl

Import reads the local JSONL directly, including original tool calls, tool results, thinking and metadata blocks. It preserves UTF-8 and line endings; large originals are fragmented and verified on reconstruction. Rerun the same import after an interruption: accepted fragments deduplicate. Changed records with the same UUID remain separate revisions. Compaction summaries, malformed lines and nonconversation process metadata are explicitly counted as exclusions. This is original-conversation capture, not a promise to reproduce every process-metadata line in a file.

Memory service availability and account usage limits still apply. A published client or qualified worker artifact alone does not activate the service. If the bundled record is qualification-only, connect refuses it until an independently published production client is installed. The installed release cannot learn replacement trust pins from the runtime.

Trust details

The package pins the AWS Nitro Enclaves root certificate by its DER SHA256 and verifies the signed attestation certificate chain, current timestamp, non-debug measurements and exact approved PCR0/PCR8 before sealing memory. The public AWS root certificate and exact worker/model/tokenizer record accompany the release. AWS reference: https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html

The application repository is private. The public release-only repository contains the reviewed client source, wheel, public certificates and release metadata; no application repository history, private settings or customer content. Each new version still requires immutable governed publication. Do not interpret same-origin downloads as satisfying that independent gate.
