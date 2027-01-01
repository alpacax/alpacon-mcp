def parse_env_int(name: str, raw: str | None, default: int) -> int:
    """The non-negative integer in ``raw``, the value of ``name``; unset or blank is
    ``default``. Raises ValueError naming the variable for anything else."""
    text = (raw or '').strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError:
        value = -1
    if value < 0:
        raise ValueError(f'{name} must be a non-negative integer, got {text!r}')
    return value
