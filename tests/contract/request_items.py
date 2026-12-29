"""What Alpacon requires of each list entry in a Work Session modification.

The OpenAPI snapshot records top-level fields only, so these types check the
entries of execution_plan and sudo_policies.
"""

from typing import Annotated, Literal, NotRequired, TypedDict
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    ConfigDict,
    Field,
    NonNegativeInt,
    TypeAdapter,
    ValidationError,
    with_config,
)

type Text = Annotated[str, Field(min_length=1)]
type Account = Annotated[str, Field(min_length=1, max_length=128)]

_NO_EXTRA = ConfigDict(extra='forbid')


@with_config(_NO_EXTRA)
class PlanFile(TypedDict):
    interpreter: Text
    path: Annotated[str, Field(pattern='^/')]
    content: Text
    args: NotRequired[list[str]]


@with_config(_NO_EXTRA)
class PlanStep(TypedDict):
    server: UUID
    username: Account
    groupname: NotRequired[str]
    line: NotRequired[Text]
    shell: NotRequired[Literal['system']]
    file: NotRequired[PlanFile]
    proposed_class: Literal['read', 'write', 'destructive']
    expected_result: NotRequired[str]
    evidence_steps: NotRequired[list[NonNegativeInt]]


@with_config(_NO_EXTRA)
class SudoPolicy(TypedDict):
    id: NotRequired[UUID]
    commands: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=512)]], Field(min_length=1)
    ]
    session_authorized: NotRequired[bool]
    allow_bypass_mfa: NotRequired[bool]
    reason: NotRequired[Annotated[str, Field(max_length=1024)]]
    valid_until: NotRequired[AwareDatetime | None]
    users: NotRequired[list[UUID]]


def _one_run(step: PlanStep) -> PlanStep:
    if ('line' in step) == ('file' in step):
        raise ValueError('a step runs either a line or a file')
    return step


ITEMS: dict[str, TypeAdapter[list[PlanStep]] | TypeAdapter[list[SudoPolicy]]] = {
    'execution_plan': TypeAdapter(list[Annotated[PlanStep, AfterValidator(_one_run)]]),
    'sudo_policies': TypeAdapter(list[SudoPolicy]),
}


def item_errors(body: object) -> list[str]:
    """Each entry of a request body that Alpacon would refuse, as field: reason."""
    errors: list[str] = []
    if not isinstance(body, dict):
        return errors
    for field in ITEMS.keys() & body.keys():
        try:
            ITEMS[field].validate_python(body[field])
        except ValidationError as exc:
            errors.extend(
                f'{".".join(map(str, (field, *error["loc"])))}: {error["msg"]}'
                for error in exc.errors()
            )
    return errors
