"""List and filter the AMIs of an account/region for the UI. Pure functions where possible."""
import threading
import time

SORT_KEYS = {
    "created": lambda r: r["created"] or "",
    "name": lambda r: (r["name"] or "").lower(),
    "image_id": lambda r: r["image_id"],
    "account": lambda r: r["account_id"],
    "arch": lambda r: r["arch"] or "",
    "platform": lambda r: (r["platform"] or "").lower(),
    "size_gb": lambda r: r["size_gb"] or 0,
    "encrypted": lambda r: int(r["encrypted"]),
    "last_scanned": lambda r: (r.get("last") or {}).get("started_at") or 0,
    "last_total": lambda r: (r.get("last") or {}).get("total") or 0,
}


def normalise(image, account_id, region):
    """One describe_images entry -> the row the UI shows."""
    root = image.get("RootDeviceName")
    ebs = [m for m in image.get("BlockDeviceMappings", []) if m.get("Ebs", {}).get("SnapshotId")]
    mapping = next((m for m in ebs if m.get("DeviceName") == root), ebs[0] if ebs else None)
    snap = mapping["Ebs"]["SnapshotId"] if mapping else None
    state = image.get("State", "")
    reason = None
    if state != "available":
        reason = f"image is {state}"
    elif image.get("RootDeviceType") != "ebs" or not snap:
        reason = "no EBS root snapshot (instance-store AMI)"
    return {
        "image_id": image["ImageId"], "account_id": account_id, "region": region,
        "name": image.get("Name") or next((t["Value"] for t in image.get("Tags", []) if t["Key"] == "Name"), ""),
        "description": image.get("Description") or "",
        "created": image.get("CreationDate"), "arch": image.get("Architecture"),
        "platform": image.get("PlatformDetails") or image.get("Platform") or "",
        "state": state, "snapshot_id": snap,
        "size_gb": (mapping or {}).get("Ebs", {}).get("VolumeSize"),
        "encrypted": bool((mapping or {}).get("Ebs", {}).get("Encrypted")),
        "scannable": reason is None, "unscannable_reason": reason,
    }


def fetch_amis(session, account_id, region):
    ec2 = session.client("ec2", region_name=region)
    images = []
    for page in ec2.get_paginator("describe_images").paginate(Owners=["self"]):
        images.extend(page.get("Images", []))
    return [normalise(i, account_id, region) for i in images]


class AmiCache:
    """Per (account, region) cache so paging and sorting do not call AWS every time."""

    def __init__(self, ttl_s=120):
        self.ttl_s = ttl_s
        self._lock = threading.Lock()
        self._data = {}

    def get(self, key, loader, refresh=False):
        with self._lock:
            hit = self._data.get(key)
            if hit and not refresh and time.time() - hit[0] < self.ttl_s:
                return hit[1]
        rows = loader()
        with self._lock:
            self._data[key] = (time.time(), rows)
        return rows


def query(rows, q=None, sort="created", desc=True, page=1, per_page=25, only_scannable=False):
    """Filter, sort (stable, ties by id) and page. Returns {total, page, per_page, rows}."""
    if q:
        needle = q.lower()
        rows = [r for r in rows if needle in r["image_id"].lower() or needle in (r["name"] or "").lower()
                or needle in (r["description"] or "").lower()]
    if only_scannable:
        rows = [r for r in rows if r["scannable"]]
    key = SORT_KEYS.get(sort, SORT_KEYS["created"])
    rows = sorted(rows, key=lambda r: r["image_id"])
    rows = sorted(rows, key=key, reverse=bool(desc))
    per_page = max(1, min(int(per_page), 200))
    pages = max(1, -(-len(rows) // per_page))
    page = max(1, min(int(page), pages))
    return {"total": len(rows), "page": page, "pages": pages, "per_page": per_page,
            "rows": rows[(page - 1) * per_page: page * per_page]}
