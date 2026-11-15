"""Use the controller's reviewed CNI artifact validator."""

from certweaver.kubeadm import inspect_cni_artifact, validate_cni_artifact, validate_cni_stage_order


class FilterModule:
    def filters(self):
        return {
            "certweaver_validate_cni_artifact": validate_cni_artifact,
            "certweaver_inspect_cni_artifact": inspect_cni_artifact,
            "certweaver_validate_cni_stage_order": validate_cni_stage_order,
        }
