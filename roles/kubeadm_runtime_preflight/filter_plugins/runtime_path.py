"""Build the exact parent path list for a canonical local CRI endpoint."""

import re

from ansible.errors import AnsibleFilterError


def cri_parent_paths(uri):
    if not isinstance(uri, str) or not re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", uri):
        raise AnsibleFilterError("CRI endpoint must be a local Unix socket URI")
    parts = uri[len("unix:///"):].split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise AnsibleFilterError("CRI endpoint must use a canonical path")
    return ["/"] + ["/" + "/".join(parts[:index]) for index in range(1, len(parts))]


class FilterModule:
    def filters(self):
        return {"certweaver_cri_parent_paths": cri_parent_paths}
