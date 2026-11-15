"""Validate bootstrap inputs using the controller's canonical renderer."""

from certweaver.kubeadm import validate_init_configuration
from certweaver.kubeadm_packages import prepare_package_inputs


class FilterModule:
    def filters(self):
        return {
            "certweaver_validate_kubeadm_init": validate_init_configuration,
            "certweaver_kubeadm_prepare_package_inputs": prepare_package_inputs,
        }
