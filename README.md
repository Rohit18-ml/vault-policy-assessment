HashiCorp Vault Least-Privilege Policy Assessment
Environment & Tool Details
Vault Version: Vault v2.2.2 (replace with your exact vault --version output if different)

Server Mode: Local disposable development server (vault server -dev on http://127.0.0.1:8200)

Secrets Engine: KV Secrets Engine Version 2 mounted at secret/

Policy Name: demo-a-reader (attached to a restricted token created with -no-default-policy)

Security Analysis: Why the Inherited Policy Was Overly Broad
The inherited policy granted:

path "secret/data/*" {
  capabilities = ["read", "update"]
}
This exceeds least privilege for a deployment job that only needs to read demo-a in two ways:

Wildcard Scope (secret/data/*): Grants access to all secrets under the secret/ mount (including unrelated application secrets like demo-b), rather than scoping strictly to secret/data/demo-a.

Excess Write Capability ("update"):

On existing secrets: Grants permission to overwrite or rotate existing secret values (update) at any path under secret/data/*. A read-only deployment job should never modify stored credentials.

On absent secrets: In Vault's capability model, writing to a path that does not yet exist evaluates the create capability rather than update. While ["read", "update"] blocks first-time creation of absent paths (because create is absent), it still permits overwriting any secret that already exists. Removing "update" ensures neither creation nor modification is possible.

CLI Path vs. KV v2 API/Policy Path
CLI Path (vault kv get -mount=secret demo-a): The vault kv CLI abstracts KV v2's internal routing and accepts the logical path demo-a under -mount=secret.

API & ACL Policy Path (secret/data/demo-a): Internally, KV v2 separates secret values (/data/) from metadata (/metadata/). Both direct HTTP API requests (/v1/secret/data/demo-a) and HCL ACL policies must target secret/data/demo-a.

Corrected Least-Privilege Policy (demo-a-reader.hcl)
path "secret/data/demo-a" {
  capabilities = ["read"]
}
Verification Procedure
Start a fresh Vault dev server:vault server -dev

In a second terminal, upload demo-a-reader.hcl and a disposable assessment-existing policy using the root token, then issue a restricted token with no default policy:export VAULT_ADDR='http://127.0.0.1:8200'export VAULT_TOKEN='<ROOT_TOKEN>'vault policy write demo-a-reader demo-a-reader.hclvault policy write assessment-existing <(echo 'path "secret/data/placeholder" { capabilities = ["read"] }')vault token create -policy=demo-a-reader -no-default-policy

Run the automated verification script (with both demo-a and demo-b initially absent):ROOT_TOKEN='<ROOT_TOKEN>' RESTRICTED_TOKEN='<RESTRICTED_TOKEN>' ./verify-permissions.sh

Review verification-output.txt confirming:

Creation of absent demo-a and demo-b is denied (403).

After root seeds dummy values, reading demo-a succeeds while reading demo-b and updating demo-a or demo-b are denied (403).

Listing, reading, creating, updating, and deleting ACL policies under /v1/sys/policies/acl are all denied (403).

Limitations of the Disposable Dev Environment
In-Memory Storage Only: vault server -dev stores all policies, tokens, and secrets in RAM; stopping the server permanently erases all state.

Unencrypted Loopback Transport: The dev server listens over plain HTTP on 127.0.0.1:8200 without TLS and auto-unseals with a single in-memory unseal key, which is unsuitable for shared networks or production workloads.

Static Token Authentication: Testing uses a manually issued static token rather than dynamic workload authentication (such as AppRole, Kubernetes, or OIDC auth methods) and omits audit logging and persistent HA storage (e.g., Integrated Raft).

Save the file: Press Ctrl + S in the editor (confirm the white dot next to README.md on the editor tab disappears).

Verify in Terminal 2: Run ls -la to confirm README.md, demo-a-reader.hcl, verify-permissions.sh, and verification-output.txt are all present and non-empty, then run your Phase 8 git add, git commit, and git push origin main commands.
