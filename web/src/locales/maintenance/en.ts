export default {
  "maintenance.title": "Proxy maintenance",
  "maintenance.read": "Read current maintenance state",
  "maintenance.pause": "Pause new proxy operations",
  "maintenance.resume": "Resume new proxy operations",
  "maintenance.confirm": "Confirm this change",
  "maintenance.cancel": "Cancel",
  "maintenance.accepting": "Accepting new operations",
  "maintenance.paused": "New operations paused",
  "maintenance.saved": "Saved admission setting",
  "maintenance.runtime": "Observed runtime setting",
  "maintenance.active": "Active operations observed",
  "maintenance.zero": "No active operations observed",
  "maintenance.savedRevision": "Saved policy revision",
  "maintenance.runtimeRevision": "Observed runtime revision",
  "maintenance.durableRevision": "Last durable application checkpoint",
  "maintenance.unknown": "Unknown",
  "maintenance.scope":
    "Pausing prevents new authenticated proxy operations. Existing operations and node management continue.",
  "maintenance.shutdown":
    "After pausing, use Online connection drain to stop listeners and wait for local connection owners. The lease counter cannot prove empty HTTP, HTTP/2, TLS or QUIC queues, even at zero. Do not force-stop from this count.",
  "maintenance.confirmHint":
    "Submit once using the displayed node, policy revision and ownership epoch. The saved setting and runtime application are separate facts. Read current state explicitly after the reply.",
  "maintenance.confirmRemote":
    "This request goes directly to the selected node. It will not be queued or retried.",
  "maintenance.historical":
    "This is an earlier observation, not current state. Read again before making another decision.",
  "maintenance.localControlled":
    "Another controller owns this node. Local maintenance changes are blocked.",
  "maintenance.remoteUnavailable":
    "Check the target registration, rollback status and management grant.",
  "maintenance.otherChange":
    "Review the unresolved node change before starting another change.",
  "maintenance.sequenceExhausted":
    "The policy revision limit has been reached.",
  "maintenance.expectedRevision": "Original policy revision",
  "maintenance.expectedEpoch": "Original ownership epoch",
  "maintenance.acknowledge": "I reviewed current state; allow a new decision",
  "maintenance.acknowledgeHint":
    "This only clears the browser reminder. It neither declares the original change successful nor repeats it. A new change needs a fresh read and confirmation.",
} as const;
