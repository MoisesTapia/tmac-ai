from typing import Any, Dict
from pydantic import BaseModel


def is_unresolved_reference(value: Any) -> bool:
    """Return True for CloudFormation intrinsic-function dicts (e.g. {"Ref": "..."}).

    These are deploy-time values that cannot be statically compared, so no condition
    should produce a finding from them.  Always False for Terraform resources.
    """
    if not isinstance(value, dict) or len(value) != 1:
        return False
    key = next(iter(value))
    # CloudFormation intrinsic functions: Ref, Fn::* (e.g. Fn::If, Fn::Sub)
    return key == "Ref" or key.startswith("Fn::")


class ResourceModel(BaseModel):
    resource_type: str
    name: str
    attributes: Dict[str, Any]
    source_file: str
    line_number: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()
