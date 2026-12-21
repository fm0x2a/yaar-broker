"""m365-broker: Microsoft 365 for agents (any MCP harness) through a credential broker that runs as its
own OS user. The agent calls a verb; the broker holds the tokens, calls Microsoft Graph with the profile's
delegated scopes and writes an audit line. The agent's OS user never reads a token.

Modules:
  verbs          the verb table: the delegated scopes each verb needs, and whether it writes
  config         the broker's TOML config, parsed into frozen dataclasses
  actions        one planner per verb: parse and check the arguments, then the Graph work
  service        one request: caller, profile, verb, an optional hook, the call, the audit line
  graph          Graph calls: Graph URLs only, retries on throttling, token never sent past a redirect
  custody        token custody seam; Linux backend on MSAL (keyring-encrypted, or a store only its user reads)
  channel        agent-to-broker channel seam; Linux backend on a Unix socket with an SO_PEERCRED check
  confine        file confinement seam; POSIX backend: per-agent inbox and outbox, no link ever followed
  preflight      start-time checks of the OS settings and the files layout
  install_check  root-run checks that no agent uid reaches the broker's user (groups, sudo)
  audit          one JSON line per call, never content
  serve          the service's entry point (systemd socket activation)
  login          a person signs a profile in or out, as the broker's user (browser sign-in; the broker is a confidential client)
"""
from .config import BrokerConfig, Profile, load_config, parse_config
from .errors import GraphError, Refusal
from .service import Broker, Call, Hook, NoHook
from .verbs import VERBS, Verb

__all__ = ["Broker", "BrokerConfig", "Call", "GraphError", "Hook", "NoHook", "Profile", "Refusal", "VERBS", "Verb",
           "load_config", "parse_config"]
