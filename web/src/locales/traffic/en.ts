import type zh from "./zh";

export default {
  "menu.traffic": "Traffic",
  "traffic.title": "Traffic accounting",
  "traffic.description":
    "The page reads payload counts when you open it, change the query or refresh. These snapshots do not measure bandwidth or determine charges.",
  "traffic.about": "How traffic is counted",
  "traffic.open": "Traffic",
  "traffic.dimension": "Entity",
  "traffic.node": "Node",
  "traffic.user": "User",
  "traffic.credential": "Credential",
  "traffic.pool": "Selected pool",
  "traffic.id": "Entity ID",
  "traffic.idHint": "Enter the full ID",
  "traffic.selectUser": "Browse users",
  "traffic.selectPool": "Browse pools",
  "traffic.apply": "View",
  "traffic.invalidId": "Enter a valid entity ID in place of the display name.",
  "traffic.protocol": "Protocol",
  "traffic.allProtocols": "All protocols",
  "traffic.resolution": "Window",
  "traffic.minute": "Minute",
  "traffic.hour": "Hour",
  "traffic.day": "Day",
  "traffic.refresh": "Refresh",
  "traffic.previous": "Refresh failed. The previous snapshot is still shown.",
  "traffic.definition":
    "Upload runs from the client to the egress. Download runs in reverse. Payload accepted by the transport API does not guarantee delivery. Counts exclude proxy negotiation, HTTP framing and outer TLS/QUIC. They include TLS/SSH inside CONNECT. History approximates UTC windows using checkpoints, which may differ from the checkpoint for totals.",
  "traffic.local":
    "Each node counts traffic independently. Totals exclude other nodes.",
  "traffic.remoteUnavailable": "Remote traffic is unavailable",
  "traffic.remoteHint":
    "Node counts come from a persistent cache. User, credential and pool queries read saved counts on demand. Cached data cannot confirm current reachability or authorization.",
  "traffic.remoteDurableOnly":
    "Only saved counts are available remotely. In-memory counts and run status are unknown.",
  "traffic.remoteOpenRun":
    "The source has no confirmed clean shutdown. Some counts may still be unsaved.",
  "traffic.noData": "No verified saved counts are available.",
  "traffic.cacheHint": "Remote cache",
  "traffic.onDemandHint": "On demand",
  "traffic.collectorUnavailable":
    "The collector is unavailable. Target run status is unknown.",
  "traffic.sourceSuccess": "Last success",
  "traffic.sourceAge": "Age at retrieval",
  "traffic.targetRevision": "Registration revision",
  "traffic.source.pending":
    "Waiting for remote collection. Traffic is unknown.",
  "traffic.source.ready": "Last read succeeded",
  "traffic.source.stale":
    "Remote data is stale. Any counts shown are historical.",
  "traffic.source.unsupported":
    "The target does not support traffic accounting; any historical data is old cache only",
  "traffic.source.unavailable":
    "The target cannot currently be read; any data is old cache, not zero current traffic",
  "traffic.source.not_authorized":
    "This node identity is not currently authorized by the target; any data is previously imported historical cache",
  "traffic.source.continuity_error":
    "Remote meter continuity validation failed; retained history does not mean the new epoch was accepted",
  "traffic.source.paused":
    "Target collection is paused; no automatic target reads occur, while retained cache remains viewable",
  "traffic.totals": "Cumulative payload",
  "traffic.liveTotal": "Current total",
  "traffic.durableTotal": "Saved total",
  "traffic.cumulativeHint":
    "Current totals include saved counts. Do not add them together.",
  "traffic.durableUpload": "Saved upload",
  "traffic.durableDownload": "Saved download",
  "traffic.apiOnly":
    "No active proxy run in this process. In-memory counts are unknown. Other processes may still be running.",
  "traffic.noWarnings": "No metering issues reported for these totals.",
  "traffic.warning": "Data completeness",
  "traffic.loss": "Unsaved counts may have been lost. Totals are lower bounds.",
  "traffic.gap":
    "Some historical windows are missing. Missing samples are not zero traffic.",
  "traffic.clock":
    "The clock was unavailable or discontinuous; UTC window attribution may be incomplete.",
  "traffic.checkpointError":
    "The last checkpoint failed. Accepted bytes remain in memory; persistence may be delayed.",
  "traffic.checkpointStage.sample": "Failed while sampling counters.",
  "traffic.checkpointStage.write_admission": "Could not acquire a writer slot.",
  "traffic.checkpointStage.update_gate":
    "Could not acquire the policy update lock.",
  "traffic.checkpointStage.store": "Failed during storage or run validation.",
  "traffic.checkpointStage.worker":
    "The storage worker did not complete normally.",
  "traffic.checkpointStage.observation":
    "Could not confirm local checkpoint state.",
  "traffic.saturated": "Counters saturated. ≥ marks a lower bound.",
  "traffic.metadata": "Meter details",
  "traffic.origin": "Origin node ID",
  "traffic.epoch": "Independent meter epoch",
  "traffic.started": "Meter start",
  "traffic.checkpoint": "Durable checkpoint sequence",
  "traffic.checkpointAt": "Last checkpoint",
  "traffic.observedAt": "Snapshot time",
  "traffic.run": "This process's active run ID",
  "traffic.clean": "Latest durable run marker",
  "traffic.cleanYes": "Clean finish confirmed",
  "traffic.cleanNo": "Open / clean finish unconfirmed",
  "traffic.completedAt": "Last complete checkpoint cycle",
  "traffic.cycleAge": "Cycle age when retrieved",
  "traffic.history": "History",
  "traffic.historyHint":
    "↑ Upload　↓ Download　≥ Lower bound　— No sample. Missing windows and protocols have unknown traffic. UTC windows are shown in local time.",
  "traffic.noCredentialHistory":
    "Credentials only have totals. See the user, node or selected pool for history.",
  "traffic.window": "Window start",
  "traffic.upload": "Upload",
  "traffic.download": "Download",
  "traffic.unknown": "No sample",
  "traffic.noHistory":
    "No durable windows for this filter; this does not mean zero traffic.",
  "traffic.pageRange": "Window starts on this page from {first} to {last}",
  "traffic.retentionFloor": "Retained from {time}",
  "traffic.retentionGap":
    "The requested cursor precedes the retention floor. Earlier coverage is unknown.",
  "traffic.pageSize": "Windows per page",
  "traffic.invalidQuery":
    "Invalid traffic filter. Check the entity ID, window and cursor.",
  "traffic.busy": "Traffic reads are temporarily busy. Retry manually shortly.",
  "traffic.unavailable":
    "Traffic is unavailable; no zeroes or samples replace it. Check node version and durable storage.",
  "traffic.changed":
    "The meter epoch changed during this read. Retrieve a consistent snapshot again.",
} satisfies Record<keyof typeof zh, string>;
