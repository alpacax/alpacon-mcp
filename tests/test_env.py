import pytest

from utils.env import parse_env_int


@pytest.mark.parametrize('raw', [None, '', '  '])
def test_an_unset_or_blank_variable_reads_as_the_default(raw):
    assert parse_env_int('SOME_NUMBER', raw, 60) == 60


@pytest.mark.parametrize(('raw', 'expected'), [('5', 5), (' 0 ', 0)])
def test_a_set_variable_overrides_the_default(raw, expected):
    assert parse_env_int('SOME_NUMBER', raw, 60) == expected


@pytest.mark.parametrize('raw', ['abc', '1.5', '-1'])
def test_an_unusable_value_is_refused_by_variable_name(raw):
    with pytest.raises(ValueError, match='SOME_NUMBER'):
        parse_env_int('SOME_NUMBER', raw, 60)
