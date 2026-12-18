"""Unit tests for system_info_tools: system, OS, users, groups, packages, network, disk."""

import asyncio
import contextlib
from http import HTTPStatus
from unittest.mock import patch

import pytest

from tests.conftest import HTTP_ERROR_ENVELOPE, http_client_fixture, published_rule
from tests.json_assertions import json_container, json_object, json_string
from tools.system_info_tools import (
    get_disk_info,
    get_network_interfaces,
    get_os_version,
    get_server_overview,
    get_system_info,
    get_system_time,
    list_system_groups,
    list_system_packages,
    list_system_users,
)

mock_http_client = http_client_fixture('tools.system_info_tools')

SERVER_ID = '550e8400-e29b-41d4-a716-446655440001'


class TestGetSystemInfo:
    @pytest.mark.asyncio
    async def test_system_info_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'hostname': 'web-server-1',
            'kernel': 'Linux 5.4.0-74-generic',
            'architecture': 'x86_64',
            'cpu_cores': 4,
            'cpu_model': 'Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz',
            'total_memory': 8589934592,
            'uptime': 123456,
            'load_average': [0.5, 0.7, 0.8],
        }

        result = await get_system_info(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        # Verify response structure
        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert 'data' in result
        assert json_object(result['data'])['hostname'] == 'web-server-1'

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/info/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_system_info_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await get_system_info(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])
        mock_http_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_system_info_error_envelope(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_system_info(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert json_string(result['message']).startswith('Failed to ')
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert 'data' not in result


class TestGetOsVersion:
    @pytest.mark.asyncio
    async def test_os_version_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'name': 'Ubuntu',
            'version': '20.04.2 LTS',
            'codename': 'focal',
            'id': 'ubuntu',
            'id_like': 'debian',
            'version_id': '20.04',
            'version_codename': 'focal',
            'description': 'Ubuntu 20.04.2 LTS',
        }

        result = await get_os_version(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert json_object(result['data'])['name'] == 'Ubuntu'
        assert json_object(result['data'])['version'] == '20.04.2 LTS'

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/os/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_os_version_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await get_os_version(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])


class TestListSystemUsers:
    @pytest.mark.asyncio
    async def test_list_users_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'count': 3,
            'results': [
                {
                    'username': 'root',
                    'uid': 0,
                    'gid': 0,
                    'home': '/root',
                    'shell': '/bin/bash',
                    'login_enabled': True,
                },
                {
                    'username': 'ubuntu',
                    'uid': 1000,
                    'gid': 1000,
                    'home': '/home/ubuntu',
                    'shell': '/bin/bash',
                    'login_enabled': True,
                },
                {
                    'username': 'www-data',
                    'uid': 33,
                    'gid': 33,
                    'home': '/var/www',
                    'shell': '/usr/sbin/nologin',
                    'login_enabled': False,
                },
            ],
        }

        result = await list_system_users(
            server_id=SERVER_ID,
            workspace='testworkspace',
            username_filter='ubuntu',
            login_enabled_only=True,
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['username_filter'] == 'ubuntu'
        assert result['login_enabled_only'] is True
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert json_object(result['data'])['count'] == 3

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/users/',
            token='test-token',
            params={
                'server': SERVER_ID,
                'search': 'ubuntu',
                'login_enabled': 'true',
            },
        )

    @pytest.mark.asyncio
    async def test_list_users_minimal_params(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 10, 'results': []}

        result = await list_system_users(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'success'
        assert result['username_filter'] is None
        assert result['login_enabled_only'] is False
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/users/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_list_users_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await list_system_users(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_list_users_error_envelope(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await list_system_users(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert json_string(result['message']).startswith('Failed to ')
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['server_id'] == SERVER_ID
        assert 'data' not in result

    @pytest.mark.asyncio
    async def test_list_system_users_sends_page_and_page_size(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {
            'count': 101,
            'current': 2,
            'previous': 1,
            'next': None,
            'last': 2,
            'results': [{'username': 'alice'}],
        }

        result = await list_system_users(
            server_id=SERVER_ID, workspace='testworkspace', page=2, limit=100
        )

        assert result['status'] == 'success'
        assert result['data'] == mock_http_client.get.return_value
        assert mock_http_client.get.call_args.kwargs['params'] == {
            'page': 2,
            'page_size': 100,
            'server': SERVER_ID,
        }


class TestListSystemGroups:
    @pytest.mark.asyncio
    async def test_list_groups_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'count': 4,
            'results': [
                {'groupname': 'root', 'gid': 0, 'members': ['root']},
                {'groupname': 'sudo', 'gid': 27, 'members': ['ubuntu']},
                {'groupname': 'docker', 'gid': 999, 'members': ['ubuntu', 'user1']},
                {'groupname': 'www-data', 'gid': 33, 'members': []},
            ],
        }

        result = await list_system_groups(
            server_id=SERVER_ID,
            workspace='testworkspace',
            groupname_filter='docker',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['groupname_filter'] == 'docker'
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert json_object(result['data'])['count'] == 4

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/groups/',
            token='test-token',
            params={
                'server': SERVER_ID,
                'search': 'docker',
            },
        )

    @pytest.mark.asyncio
    async def test_list_groups_no_filter(self, mock_http_client, mock_token_manager):
        mock_http_client.get.return_value = {'count': 0, 'results': []}

        result = await list_system_groups(
            server_id=SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'success'
        assert result['groupname_filter'] is None
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/groups/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_list_groups_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await list_system_groups(
            server_id=SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_list_system_groups_sends_page_and_page_size(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 80, 'results': []}

        result = await list_system_groups(
            server_id=SERVER_ID, workspace='testworkspace', page=3, limit=25
        )

        assert result['status'] == 'success'
        assert mock_http_client.get.call_args.kwargs['params'] == {
            'page': 3,
            'page_size': 25,
            'server': SERVER_ID,
        }

    @pytest.mark.parametrize('limit', [0, -5])
    @pytest.mark.asyncio
    async def test_list_system_groups_rejects_a_non_positive_page_size(
        self, limit, mock_http_client, mock_token_manager
    ):
        result = await list_system_groups(
            server_id=SERVER_ID, workspace='testworkspace', limit=limit
        )

        assert result['status'] == 'error'
        assert result['field'] == 'limit'
        mock_http_client.get.assert_not_called()


class TestListSystemPackages:
    @pytest.mark.asyncio
    async def test_list_packages_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'count': 2,
            'results': [
                {
                    'name': 'nginx',
                    'version': '1.18.0-6ubuntu14.3',
                    'architecture': 'amd64',
                    'status': 'installed',
                    'description': 'small, powerful, scalable web/proxy server',
                },
                {
                    'name': 'nginx-common',
                    'version': '1.18.0-6ubuntu14.3',
                    'architecture': 'all',
                    'status': 'installed',
                    'description': 'small, powerful, scalable web/proxy server - common files',
                },
            ],
        }

        result = await list_system_packages(
            server_id=SERVER_ID,
            workspace='testworkspace',
            package_name='nginx',
            architecture='amd64',
            limit=50,
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['package_name'] == 'nginx'
        assert result['architecture'] == 'amd64'
        assert result['limit'] == 50
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert json_object(result['data'])['count'] == 2

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/packages/',
            token='test-token',
            params={
                'server': SERVER_ID,
                'page_size': 50,
                'search': 'nginx',
                'arch': 'amd64',
            },
        )

    @pytest.mark.asyncio
    async def test_list_packages_minimal_params(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 500, 'results': []}

        result = await list_system_packages(
            server_id=SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'success'
        assert result['package_name'] is None
        assert result['architecture'] is None
        assert result['limit'] == 100  # Default value

        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/packages/',
            token='test-token',
            params={'server': SERVER_ID, 'page_size': 100},
        )

    @pytest.mark.asyncio
    async def test_list_packages_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await list_system_packages(
            server_id=SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_list_system_packages_sends_the_requested_page(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'count': 900, 'results': []}

        result = await list_system_packages(
            server_id=SERVER_ID, workspace='testworkspace', page=4
        )

        assert result['status'] == 'success'
        assert mock_http_client.get.call_args.kwargs['params'] == {
            'page': 4,
            'page_size': 100,
            'server': SERVER_ID,
        }


class TestGetNetworkInterfaces:
    @pytest.mark.asyncio
    async def test_network_interfaces_success(
        self, mock_http_client, mock_token_manager
    ):
        # Mock successful response
        mock_http_client.get.return_value = {
            'interfaces': [
                {
                    'name': 'lo',
                    'type': 'loopback',
                    'state': 'up',
                    'mtu': 65536,
                    'addresses': ['127.0.0.1/8', '::1/128'],
                },
                {
                    'name': 'eth0',
                    'type': 'ethernet',
                    'state': 'up',
                    'mtu': 1500,
                    'addresses': ['192.168.1.100/24', 'fe80::a00:27ff:fe4e:66a1/64'],
                    'mac': '08:00:27:4e:66:a1',
                },
            ]
        }

        result = await get_network_interfaces(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert 'interfaces' in json_container(result['data'])
        assert len(json_container(json_object(result['data'])['interfaces'])) == 2

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/interfaces/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_network_interfaces_no_token(
        self, mock_http_client, mock_token_manager
    ):
        mock_token_manager.get_token.return_value = None

        result = await get_network_interfaces(
            server_id=SERVER_ID, workspace='testworkspace'
        )

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_network_interfaces_error_envelope(
        self, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = HTTP_ERROR_ENVELOPE

        result = await get_network_interfaces(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'error'
        assert json_string(result['message']).startswith('Failed to ')
        assert result['status_code'] == HTTPStatus.NOT_FOUND
        assert result['server_id'] == SERVER_ID
        assert 'data' not in result


class TestGetDiskInfo:
    @pytest.mark.asyncio
    async def test_disk_info_success(self, mock_http_client, mock_token_manager):
        # Mock successful responses for both disks and partitions
        disks_data = {
            'disks': [
                {
                    'device': '/dev/sda',
                    'size': 107374182400,
                    'model': 'VBOX HARDDISK',
                    'type': 'hdd',
                }
            ]
        }

        partitions_data = {
            'partitions': [
                {
                    'device': '/dev/sda1',
                    'mountpoint': '/',
                    'filesystem': 'ext4',
                    'size': 107374182400,
                    'used': 45964566528,
                    'available': 61409615872,
                }
            ]
        }

        def mock_get_side_effect(*args, **kwargs):
            endpoint = kwargs.get('endpoint', '')
            if 'disks' in endpoint:
                return disks_data
            elif 'partitions' in endpoint:
                return partitions_data
            return {}

        mock_http_client.get.side_effect = mock_get_side_effect

        result = await get_disk_info(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert json_object(result['data'])['server_id'] == SERVER_ID
        assert json_object(result['data'])['region'] == 'ap1'
        assert json_object(result['data'])['workspace'] == 'testworkspace'
        assert 'disks' in json_container(result['data'])
        assert 'partitions' in json_container(result['data'])
        assert json_object(result['data'])['disks'] == disks_data
        assert json_object(result['data'])['partitions'] == partitions_data

        # Verify both endpoints were called
        assert mock_http_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_disk_info_sub_call_exception_fails(
        self, mock_http_client, mock_token_manager
    ):
        """A raised exception in one sub-call fails the whole call, not partial success."""

        disks_data = {'disks': [{'device': '/dev/sda'}]}
        partitions_error = Exception('Partitions service unavailable')

        def mock_get_side_effect(*args, **kwargs):
            endpoint = kwargs.get('endpoint', '')
            if 'disks' in endpoint:
                return disks_data
            elif 'partitions' in endpoint:
                raise partitions_error
            return {}

        mock_http_client.get.side_effect = mock_get_side_effect

        result = await get_disk_info(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'Partitions service unavailable' in json_string(result['message'])

    @pytest.mark.asyncio
    async def test_disk_info_error_envelope(self, mock_http_client, mock_token_manager):
        """An http error envelope in a sub-call is not wrapped as success."""

        disks_data = {'disks': [{'device': '/dev/sda'}]}

        def mock_get_side_effect(*args, **kwargs):
            endpoint = kwargs.get('endpoint', '')
            if 'partitions' in endpoint:
                return HTTP_ERROR_ENVELOPE
            return disks_data

        mock_http_client.get.side_effect = mock_get_side_effect

        result = await get_disk_info(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert result['status_code'] == HTTP_ERROR_ENVELOPE['status_code']
        assert json_string(result['message']).count('Failed') == 1

    @pytest.mark.asyncio
    async def test_disk_info_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await get_disk_info(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])


class TestGetSystemTime:
    @pytest.mark.asyncio
    async def test_system_time_success(self, mock_http_client, mock_token_manager):
        # Mock successful response
        mock_http_client.get.return_value = {
            'current_time': '2024-01-01T12:00:00Z',
            'timezone': 'UTC',
            'uptime': 3600,
            'boot_time': '2024-01-01T11:00:00Z',
            'uptime_human': '1 hour, 0 minutes',
        }

        result = await get_system_time(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
        )

        assert result['status'] == 'success'
        assert result['server_id'] == SERVER_ID
        assert result['region'] == 'ap1'
        assert result['workspace'] == 'testworkspace'
        assert json_object(result['data'])['current_time'] == '2024-01-01T12:00:00Z'
        assert json_object(result['data'])['timezone'] == 'UTC'

        # Verify HTTP client was called correctly
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/time/',
            token='test-token',
            params={'server': SERVER_ID},
        )

    @pytest.mark.asyncio
    async def test_system_time_no_token(self, mock_http_client, mock_token_manager):
        mock_token_manager.get_token.return_value = None

        result = await get_system_time(server_id=SERVER_ID, workspace='testworkspace')

        assert result['status'] == 'error'
        assert 'No token found' in json_string(result['message'])


class TestGetServerOverview:
    @pytest.mark.asyncio
    async def test_server_overview_success(self, mock_http_client, mock_token_manager):
        # Mock successful responses for all individual functions
        with (
            patch('tools.system_info_tools.get_system_info') as mock_sys_info,
            patch('tools.system_info_tools.get_os_version') as mock_os_version,
            patch('tools.system_info_tools.get_system_time') as mock_sys_time,
            patch('tools.system_info_tools.get_network_interfaces') as mock_network,
            patch('tools.system_info_tools.get_disk_info') as mock_disk,
        ):
            # Mock successful responses
            mock_sys_info.return_value = {
                'status': 'success',
                'data': {'hostname': 'web-server'},
            }
            mock_os_version.return_value = {
                'status': 'success',
                'data': {'name': 'Ubuntu'},
            }
            mock_sys_time.return_value = {'status': 'success', 'data': {'uptime': 3600}}
            mock_network.return_value = {
                'status': 'success',
                'data': {'interfaces': []},
            }
            mock_disk.return_value = {'status': 'success', 'data': {'disks': []}}

            result = await get_server_overview(
                server_id=SERVER_ID,
                workspace='testworkspace',
                region='ap1',
            )

            assert result['status'] == 'success'
            assert json_object(result['data'])['server_id'] == SERVER_ID
            assert json_object(result['data'])['region'] == 'ap1'
            assert json_object(result['data'])['workspace'] == 'testworkspace'

            # Verify all sections are present
            assert 'system_info' in json_container(result['data'])
            assert 'os_version' in json_container(result['data'])
            assert 'system_time' in json_container(result['data'])
            assert 'network_interfaces' in json_container(result['data'])
            assert 'disk_info' in json_container(result['data'])

            # Verify data was populated correctly
            assert (
                json_object(json_object(result['data'])['system_info'])['hostname']
                == 'web-server'
            )
            assert (
                json_object(json_object(result['data'])['os_version'])['name']
                == 'Ubuntu'
            )

            # Verify all functions were called
            mock_sys_info.assert_called_once()
            mock_os_version.assert_called_once()
            mock_sys_time.assert_called_once()
            mock_network.assert_called_once()
            mock_disk.assert_called_once()

    @pytest.mark.asyncio
    async def test_server_overview_files_each_result_under_its_own_key(
        self, mock_http_client, mock_token_manager
    ):
        parts = {
            'system_info': 'get_system_info',
            'os_version': 'get_os_version',
            'system_time': 'get_system_time',
            'network_interfaces': 'get_network_interfaces',
            'disk_info': 'get_disk_info',
        }
        with contextlib.ExitStack() as stack:
            for key, tool in parts.items():
                mock = stack.enter_context(patch(f'tools.system_info_tools.{tool}'))
                mock.return_value = {'status': 'success', 'data': {'from': key}}

            result = await get_server_overview(
                server_id=SERVER_ID, workspace='testworkspace', region='ap1'
            )

        assert result['status'] == 'success'
        assert list(json_object(result['data'])) == [
            'server_id',
            'region',
            'workspace',
            *parts,
        ]
        for key in parts:
            assert json_object(result['data'])[key] == {'from': key}

    @pytest.mark.asyncio
    async def test_server_overview_partial_failure(
        self, mock_http_client, mock_token_manager
    ):
        with (
            patch('tools.system_info_tools.get_system_info') as mock_sys_info,
            patch('tools.system_info_tools.get_os_version') as mock_os_version,
            patch('tools.system_info_tools.get_system_time') as mock_sys_time,
            patch('tools.system_info_tools.get_network_interfaces') as mock_network,
            patch('tools.system_info_tools.get_disk_info') as mock_disk,
        ):
            # Mock mixed success/failure responses
            mock_sys_info.return_value = {
                'status': 'success',
                'data': {'hostname': 'web-server'},
            }
            mock_os_version.return_value = {
                'status': 'error',
                'message': 'OS service unavailable',
            }
            mock_sys_time.side_effect = Exception('Time service error')
            mock_network.return_value = {
                'status': 'success',
                'data': {'interfaces': []},
            }
            mock_disk.return_value = {'status': 'success', 'data': {'disks': []}}

            result = await get_server_overview(
                server_id=SERVER_ID,
                workspace='testworkspace',
            )

            assert result['status'] == 'success'

            # Successful functions should have data
            assert (
                json_object(json_object(result['data'])['system_info'])['hostname']
                == 'web-server'
            )
            assert (
                json_object(json_object(result['data'])['network_interfaces'])[
                    'interfaces'
                ]
                == []
            )

            # Failed functions should have error information
            assert 'error' in json_container(json_object(result['data'])['os_version'])
            assert 'OS service unavailable' in json_string(
                json_object(json_object(result['data'])['os_version'])['error']
            )
            assert 'error' in json_container(json_object(result['data'])['system_time'])
            assert 'Time service error' in json_string(
                json_object(json_object(result['data'])['system_time'])['error']
            )

    @pytest.mark.asyncio
    async def test_server_overview_exception(
        self, mock_http_client, mock_token_manager
    ):
        def _raise_and_close_coros(*coros, **kwargs):
            # Close the coros gather() never ran, or they leak as unawaited.
            for coro in coros:
                if asyncio.iscoroutine(coro):
                    coro.close()
            raise Exception('Async processing failed')

        with patch('asyncio.gather') as mock_gather:
            mock_gather.side_effect = _raise_and_close_coros

            result = await get_server_overview(
                server_id=SERVER_ID,
                workspace='testworkspace',
            )

            assert result['status'] == 'error'
            assert 'Failed in get_server_overview' in json_string(result['message'])
            assert 'Async processing failed' in json_string(result['message'])


class TestListSystemUsersParams:
    LIST_SYSTEM_USERS_CASES = [
        pytest.param(
            {'username_filter': 'root'},
            {'server': SERVER_ID, 'search': 'root'},
            id='username_filter_only',
        ),
        pytest.param(
            {'login_enabled_only': True},
            {'server': SERVER_ID, 'login_enabled': 'true'},
            id='login_enabled_only_true',
        ),
        pytest.param(
            {'login_enabled_only': False},
            {'server': SERVER_ID},
            id='login_enabled_only_false_omits_the_key',
        ),
        pytest.param(
            {'username_filter': 'root', 'login_enabled_only': True},
            {'server': SERVER_ID, 'search': 'root', 'login_enabled': 'true'},
            id='all_filters',
        ),
        pytest.param(
            {'username_filter': ''},
            {'server': SERVER_ID, 'search': ''},
            id='blank_username_filter_forwarded',
        ),
    ]

    @pytest.mark.parametrize(
        ('tool_kwargs', 'expected_params'), LIST_SYSTEM_USERS_CASES
    )
    @pytest.mark.asyncio
    async def test_params(
        self, tool_kwargs, expected_params, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'results': []}

        result = await list_system_users(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
            **tool_kwargs,
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/users/',
            token='test-token',
            params=expected_params,
        )


class TestListSystemGroupsParams:
    LIST_SYSTEM_GROUPS_CASES = [
        pytest.param(
            {'groupname_filter': 'sudo'},
            {'server': SERVER_ID, 'search': 'sudo'},
            id='groupname_filter_only',
        ),
        pytest.param(
            {'groupname_filter': ''},
            {'server': SERVER_ID, 'search': ''},
            id='blank_groupname_filter_forwarded',
        ),
    ]

    @pytest.mark.parametrize(
        ('tool_kwargs', 'expected_params'), LIST_SYSTEM_GROUPS_CASES
    )
    @pytest.mark.asyncio
    async def test_params(
        self, tool_kwargs, expected_params, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'results': []}

        result = await list_system_groups(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
            **tool_kwargs,
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/groups/',
            token='test-token',
            params=expected_params,
        )


class TestListSystemPackagesParams:
    LIST_SYSTEM_PACKAGES_CASES = [
        pytest.param(
            {'package_name': 'openssl'},
            {'server': SERVER_ID, 'page_size': 100, 'search': 'openssl'},
            id='package_name_only',
        ),
        pytest.param(
            {'architecture': 'x86_64'},
            {'server': SERVER_ID, 'page_size': 100, 'arch': 'x86_64'},
            id='architecture_only',
        ),
        pytest.param(
            {'limit': 10},
            {'server': SERVER_ID, 'page_size': 10},
            id='limit_override',
        ),
        pytest.param(
            {'package_name': 'openssl', 'architecture': 'x86_64', 'limit': 10},
            {
                'server': SERVER_ID,
                'page_size': 10,
                'search': 'openssl',
                'arch': 'x86_64',
            },
            id='all_filters',
        ),
        pytest.param(
            {'package_name': ''},
            {'server': SERVER_ID, 'page_size': 100, 'search': ''},
            id='blank_package_name_forwarded',
        ),
        pytest.param(
            {'architecture': ''},
            {'server': SERVER_ID, 'page_size': 100, 'arch': ''},
            id='blank_architecture_forwarded',
        ),
    ]

    @pytest.mark.parametrize(
        ('tool_kwargs', 'expected_params'), LIST_SYSTEM_PACKAGES_CASES
    )
    @pytest.mark.asyncio
    async def test_params(
        self, tool_kwargs, expected_params, mock_http_client, mock_token_manager
    ):
        mock_http_client.get.return_value = {'results': []}

        result = await list_system_packages(
            server_id=SERVER_ID,
            workspace='testworkspace',
            region='ap1',
            **tool_kwargs,
        )

        assert result['status'] == 'success'
        mock_http_client.get.assert_called_once_with(
            region='ap1',
            workspace='testworkspace',
            endpoint='/api/proc/packages/',
            token='test-token',
            params=expected_params,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'tool_name, param, phrase, gone',
    [
        ('list_system_packages', 'architecture', 'x86_64 or aarch64', '(x86_64'),
    ],
)
async def test_system_info_argument_rule_lives_on_the_parameter(
    tool_name, param, phrase, gone
):
    # Given a tool whose argument rule used to sit in its description

    # When reading the published parameter and tool description
    on_parameter, on_tool = await published_rule(tool_name, param)

    # Then the parameter states the rule and the tool no longer does
    assert phrase in on_parameter
    assert gone not in on_tool


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
