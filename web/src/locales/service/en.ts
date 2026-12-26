export default {
  "menu.service": "Local proxy service",
  "service.title": "Proxy service",
  "service.refresh": "Refresh status",
  "service.changed":
    "The saved configuration changed. Load it to replace the current draft and review it before applying.",
  "service.busy":
    "Service control is busy. Look up the original operation before deciding whether to submit a new one.",
  "service.unavailable":
    "Service control is unavailable. Refresh status and check service logs.",
  "service.state.stopped": "Stopped",
  "service.state.unknown": "State unconfirmed",
  "service.state.starting": "Starting",
  "service.state.running": "Listening",
  "service.state.stopping": "Stopping",
  "service.state.failed": "Start or stop failed",
  "service.liveRevision": "Running revision {revision}",
  "service.savedEnabled": "Saved revision {revision} · Enabled",
  "service.savedDisabled": "Saved revision {revision} · Disabled",
  "service.defaultAddress": "Default client address",
  "service.noAddress": "No default address",
  "service.notTested":
    "Test connectivity with a real request using proxy credentials.",
  "service.users": "Create a user or get a connection",
  "service.startup":
    "A startup configuration file manages this node's listeners. This page is read only.",
  "service.delegated":
    "Another node controls this node. Local listener changes are unavailable.",
  "service.otherChange":
    "Review the unresolved operation on the nodes page first.",
  "service.unconfirmed": "The previous service operation is unconfirmed",
  "service.following": "Waiting for the service operation",
  "service.followingHint":
    "Checking this operation automatically. Leaving this page does not cancel it.",
  "service.noReplay":
    "Look up the original operation first. Refreshing or cancelling does not undo accepted work or retry it. If its receipt is unavailable, review current state before deciding what to do next.",
  "service.inspect": "Look up original operation",
  "service.acknowledge": "Reviewed; allow a new operation",
  "service.receipt.pending": "The operation is still pending",
  "service.receipt.applied":
    "This operation completed. Check the current listener state.",
  "service.receipt.failed":
    "This operation failed; configuration was saved. Check ports or certificates before applying again.",
  "service.receipt.interrupted":
    "A service restart interrupted the original operation. Its result cannot be treated as successful.",
  "service.configuration": "Listener configuration",
  "service.draft": "Draft",
  "service.reset": "Restore defaults",
  "service.reload": "Load saved configuration",
  "service.listener": "Listener {number}",
  "service.remove": "Remove",
  "service.protocol": "Protocol",
  "service.port": "Listen port",
  "service.host": "Client host",
  "service.publicPort": "Client port",
  "service.followPort":
    "Leave blank to follow the listen port. Enter a port to override it.",
  "service.localOnly": "This host only",
  "service.allInterfaces": "All interfaces",
  "service.specificIp": "Specific IP",
  "service.bind": "Listen IP",
  "service.add": "Add listener",
  "service.defaultEgress":
    "Uses the node's default egress without requiring IP resources. Existing user routing restrictions still apply.",
  "service.limits": "Performance and timeout",
  "service.workers": "Worker threads",
  "service.concurrent": "Concurrent limit per listener",
  "service.timeout": "Connect timeout (s)",
  "service.revisionExhausted":
    "The submitted revision is at its limit. Check the saved configuration.",
  "service.invalid":
    "Check listen IPs, ports, and client hosts. Each TCP or UDP bind must be unique.",
  "service.apply": "Save and apply",
  "service.start": "Enable proxy",
  "service.stop": "Stop proxy",
  "service.confirmStart": "Enable proxy?",
  "service.confirmApply": "Apply new listener settings?",
  "service.confirmStop": "Stop the proxy?",
  "service.drain":
    "Existing connections will drain before the new listeners start.",
  "service.startWarning":
    "Saving enables incoming connections. Clients need proxy credentials. For TLS, the client hostname must match this node’s certificate. Client addresses only generate connections. DNS and firewall rules stay unchanged.",
  "service.plaintext":
    "HTTP and SOCKS5 connections send proxy credentials in plaintext.",
  "service.stopDraft":
    "Stopping uses the saved configuration. Your draft stays on this page.",
  "service.stopWarning":
    "Stop the proxy and drain existing connections within a deadline. Users, credentials and traffic history are kept. The management UI stays available.",
  "service.error.address_in_use":
    "The listen address is in use. Choose another port.",
  "service.error.address_unavailable":
    "The listen IP is not available on this host. Check the bind address.",
  "service.error.permission_denied":
    "Cannot bind this port. Check port conflicts and system permissions.",
  "service.error.timed_out":
    "The service operation timed out. Refresh status and look up the original operation.",
  "service.error.not_ready":
    "The proxy is not ready. Check certificates and service logs.",
  "service.error.service_failed":
    "The service operation failed. Check service logs.",
};
