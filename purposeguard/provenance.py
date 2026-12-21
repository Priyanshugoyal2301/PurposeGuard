"""Conservative witness for a possible read-to-write dependency."""


def candidate_path(events, roles, source_role, destination_role):
    """Return the first same-actor read/write witness, never byte-flow proof."""
    first_read = {}
    for event in events:
        if event["result"] != "success":
            continue
        role = roles[event["resource_id"]]
        actor = event["actor_id"]
        if event["op"] == "file_read" and role == source_role:
            first_read.setdefault(actor, (event["sequence"], event["event_id"]))
        elif event["op"] == "file_write" and role == destination_role:
            prior = first_read.get(actor)
            if prior is not None and prior[0] < event["sequence"]:
                return prior[1], event["event_id"]
    return None
