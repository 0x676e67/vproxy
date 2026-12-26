export default {
  "inbox.title": "Unread notifications",
  "inbox.unread": "Unread",
  "inbox.markAll": "Mark all as read",
  "inbox.readHint":
    "Read status is shared by all administrators on this node. Alerts stay unchanged. New changes appear here.",
  "inbox.empty": "No unread notifications",
  "inbox.progress": "Marked {count} as read",
  "inbox.details": "Event #{id}",
  "inbox.older": "Older unread notifications",
  "inbox.history": "Events",
  "inbox.review": "Review results",
  "alertEvents.title": "Events",
  "alertEvents.conflict":
    "The episode state changed. Read it again before another acknowledgement.",
  "alertEvents.storeCapacity":
    "History storage has reached its limit. Check the original acknowledgement result before another action.",
  "alertEvents.scope":
    "Events stored here. Source filters stay local. Event numbers search all sources.",
  "alertEvents.warning":
    "History can differ from current health. Marking an alert as read applies to all administrators on this node and leaves the alert unchanged.",
  "alertEvents.refresh": "Refresh events",
  "alertEvents.eventId": "Event number",
  "alertEvents.observer": "Observing management node",
  "alertEvents.lookup": "Find event",
  "alertEvents.invalidId":
    "Enter a positive event number without leading zeros.",
  "alertEvents.missing":
    "This record is not retained. Missing or trimmed records do not prove that an event never occurred.",
  "alertEvents.trimmed":
    "Older events have been removed by the retention limit. Their episodes may still be retained.",
  "alertEvents.empty": "No retained events on this page",
  "alertEvents.episode": "Episode",
  "alertEvents.transition": "Event and change",
  "alertEvents.transition.opened": "Alert opened",
  "alertEvents.transition.reason_changed": "Reason changed",
  "alertEvents.transition.recovered": "Recovery observed",
  "alertEvents.transition.unmonitored": "Monitoring ended",
  "alertEvents.transition.acknowledged": "Marked event #{id} as read",
  "alertEvents.recorded": "Recorded at",
  "alertEvents.boot": "Observation process ID",
  "alertEvents.incident": "Original incident ID",
  "alertEvents.end.source_unmonitored": "Source monitoring ended",
  "alertEvents.end.monitor_restarted": "Monitoring ended on restart",
  "alertEvents.unknownTime": "Unknown",
  "alertEvents.outsideDate":
    "Unix milliseconds: {value} (outside the displayable date range)",
  "alertEvents.openEpisode": "Latest state",
  "alertEvents.episodeTitle": "Episode",
  "alertEvents.episodeHint":
    "Latest recorded state. No new health check was run.",
  "alertEvents.latest": "Latest transition",
  "alertEvents.acknowledged": "Read",
  "alertEvents.unacknowledged": "Unread",
  "alertEvents.previousAck": "Unread change",
  "alertEvents.ackSequence": "Last event marked as read",
  "alertEvents.ackBy": "Marked by",
  "alertEvents.ackAt": "Marked at",
  "alertEvents.ack": "Mark as read",
  "alertEvents.confirm": "Mark this state as read?",
  "alertEvents.confirmHint":
    "All administrators on this node will see the read status. This leaves alerts, monitoring and tasks unchanged.",
  "alertEvents.unknown":
    "Read status unknown. Check the original episode before taking further action. Do not resend.",
  "alertEvents.confirming": "Marking as read",
  "alertEvents.readOriginal": "Read original episode",
  "alertEvents.covered":
    "The original state has been acknowledged. This does not identify which request performed the acknowledgement.",
  "alertEvents.advanced":
    "The episode has a later state. Finishing this review does not acknowledge that new state.",
  "alertEvents.finish": "Finish this review",
  "alertEvents.finishHint":
    "Remove only this browser reminder. The original request's outcome may remain unknown; nothing will be resent.",
  "alertEvents.missingReview":
    "The original request's outcome is still unknown, and its history is no longer queryable. Finishing removes only this browser reminder; it does not undo or resend the acknowledgement.",
  "alertEvents.storage":
    "Acknowledgements are paused because browser review storage is unavailable. History reads remain available.",
  "alertEvents.capacity":
    "Review storage is full. Review existing acknowledgement results before starting another.",
  "alertEvents.badge": "Unread notifications: {count}",
  "alertEvents.badgeUnknown": "Unread notification count unknown",
  "alertEvents.back": "Back to events",
  "alertEvents.historyRisk": "Historical risk recorded",
  "alertEvents.reviewSequence": "Review event #{id}",
  "alertEvents.changedAt": "Occurred at",
};
