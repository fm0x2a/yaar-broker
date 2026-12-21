# Security

## Reporting a vulnerability

Please report security problems privately, through GitHub: this repository's **Security** tab, then
**Report a vulnerability**. Only the maintainer sees the report. Please don't open a public issue for a vulnerability.

What we most want to hear about:
- a way for an agent to read or use the broker's tokens or certificate key;
- a way past a profile's limits: a verb its scopes don't allow, a write outside its write limits, or a file outside
  its folders;
- a caller being taken for someone else (the peer-uid check, the socket, the ssh entry);
- anything in the install, the MCP client or the relay that undoes one of the guarantees in
  [broker/m365/README.md](broker/m365/README.md).

Please test only against a Microsoft 365 tenant and machines you own or are allowed to test.

## What to expect

This is a worked example, not a supported product. Reports are read and fixed as best we can, with no promised
timeline. A fix lands as an ordinary commit, with the report credited if you'd like.
