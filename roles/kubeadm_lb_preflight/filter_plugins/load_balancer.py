"""Render the managed load-balancer profile from plain JSON."""

import json

from certweaver.kubeadm import render_managed_load_balancer


def render_profile(profile_json, node_name):
    return render_managed_load_balancer(json.loads(profile_json), str(node_name))


class FilterModule:
    def filters(self):
        return {"certweaver_render_kubeadm_lb": render_profile}
