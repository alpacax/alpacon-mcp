# Contributing to Alpacon MCP server

Thank you for your interest in contributing to the Alpacon MCP server! This guide will help you get started with contributing to the project.

## 🚀 Getting started

### Prerequisites

- Python 3.12 or higher
- Git
- UV package manager (recommended)
- Active Alpacon account for testing

### Development setup

1. **Fork and Clone**
   ```bash
   git clone https://github.com/your-username/alpacon-mcp.git
   cd alpacon-mcp
   ```

2. **Set up Development Environment**
   ```bash
   # Install UV if not already installed
   curl -LsSf https://astral.sh/uv/install.sh | sh

   # Create virtual environment
   uv venv
   source .venv/bin/activate

   # Install development dependencies. Keep --extra dev on every later
   # uv sync too: a bare one uninstalls them.
   uv sync --extra dev

   # Install pre-commit hooks
   pre-commit install
   ```

   ruff, mypy, and pre-commit live only in `.venv`, so activate it in every new shell. If you ran `uv tool install` under earlier instructions, undo it with `uv tool uninstall ruff pre-commit`—that copy sits outside `uv.lock`, so a shell without the venv active runs an unpinned version.

3. **Configure Development Tokens**
   ```bash
   # Set up development configuration
   mkdir -p config
   cp config/token.json.example config/token.json
   # Edit config/token.json with your development tokens

   # Set custom config file if needed
   export ALPACON_MCP_CONFIG_FILE="./config/token.json"
   ```

4. **Verify Setup**
   ```bash
   # Run tests
   pytest

   # Check a token against the API (prompts for region and workspace)
   python main.py test

   # Lint, formatting, and type check
   ruff check .
   ruff format --check .
   mypy .
   ```

## 📋 Development guidelines

### Code style

We use the following tools for code quality:

- **ruff** for linting, import sorting, and formatting
- **mypy** for type checking

Both run as pre-commit hooks, and CI runs `ruff check`, `ruff format --check`, `mypy`, and `pytest` under a coverage floor set in `.github/workflows/test.yml`, plus a non-blocking `pip-audit` of `uv.lock` on the Python 3.14 leg.

`uv.lock` pins both versions, so `pre-commit autoupdate` has nothing to update. Upgrade one with `uv lock --upgrade-package ruff` and commit the lockfile.

Keep imports at the top of the file. A function/method-local import needs a real reason—breaking a circular import, gating an optional/heavy dependency, or deferring for a documented ordering hazard—and a one-line comment stating that reason.

```bash
# Format code
ruff format .

# Check linting
ruff check .

# Type checking
mypy .

# Or run all at once
pre-commit run --all-files
```

### Commit message format

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>[optional scope]: <description>

[optional body]

[optional footer(s)]
```

**Types:**
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

**Examples:**
```
feat(webftp): add bulk download support
fix(auth): handle expired tokens gracefully
docs(api): update server management examples
test(metrics): add integration tests for CPU metrics
```

### Branch naming

- `feature/description`: New features
- `fix/description`: Bug fixes
- `docs/description`: Documentation updates
- `refactor/description`: Code refactoring

## 🧪 Testing

### Running tests

```bash
# Run all tests
python -m pytest

# Run all tests in parallel (pytest-xdist), faster
python -m pytest -n auto

# Run with coverage
python -m pytest --cov=. --cov-report=html

# Run specific test file
python -m pytest tests/test_auth.py

# Run tests matching pattern
python -m pytest -k "test_auth"
```

### Writing tests

Tests are located in the `tests/` directory:

```
tests/
├── test_auth.py                # Authentication tests
├── test_server_tools.py        # Server management tests
├── test_metrics_tools.py       # Metrics tools tests
├── test_webftp_tools.py        # File transfer tests
├── test_work_session_tools.py  # Work Session tests
├── integration/                # Integration tests
└── conftest.py                 # Test configuration and fixtures
```

One test module per tool module, named after it.

**Example Test:**
```python
import pytest
from unittest.mock import AsyncMock, patch

from tools.server_tools import list_servers


@pytest.mark.asyncio
async def test_list_servers_success():
    """Test successful server listing."""
    with patch('tools.server_tools.http_client.get') as mock_get:
        mock_get.return_value = {
            'count': 1,
            'results': [{'id': 'srv-1', 'name': 'Test Server'}],
        }

        result = await list_servers(region='ap1', workspace='test')

        assert result['status'] == 'success'
        assert 'data' in result
        mock_get.assert_called_once()
```

### Test categories

1. **Unit Tests**: Test individual functions and methods
2. **Integration Tests**: Test API interactions
3. **MCP Protocol Tests**: Test MCP tool functionality
4. **End-to-End Tests**: Test complete workflows

### Refreshing the Alpacon OpenAPI snapshot

The request contract test uses the tenant OpenAPI document (`alpacon.urls`) with Auth0 enabled. Refresh the snapshot when targeting a new Alpacon server revision. Use a clean, trusted checkout of that revision with its dependencies synced, then run this command from the MCP repository root.

```bash
uv run python scripts/refresh_openapi_snapshot.py /path/to/alpacon-server
uv run pytest -q tests/test_openapi_contract.py
```

For a source export, pass `--commit <full-server-sha>`. The script runs `manage.py spectacular` in the server checkout with the generation environment recorded in `tests/contract/alpacon_openapi_snapshot.json`. The snapshot holds only the operations the tools call. Each keeps its path template, HTTP method, and the declared and required names of its query parameters and JSON body. A refresh updates the operations already in the file. When a tool calls a new endpoint, name it with `--add 'POST /api/your-endpoint/{id}/'`; when no tool calls an operation any more, the test asks you to delete its entry.

The server repository is private, so a maintainer runs the refresh. An outside contributor whose tool needs a new endpoint names the method and path in the PR.

Review the snapshot diff with the server changes. The test invokes registered tools with synthetic arguments and intercepts their requests. If an argument combination needs specific values or a multi-step tool needs an upstream response, update the test cases. Document a known schema mismatch with a reason only after checking it against the server contract. Remove the entry once it stops occurring.

### Plugin skill evals

Skill evals are kept locally under `plugins/alpacon/evals/`, which `.gitignore` excludes. A skill's behavior that must hold is pinned by an ordinary pytest test instead, such as the tests that run a skill's scripts directly (`tests/test_exposure_check.py`).

## 🔧 Adding new features

### Adding new tools

1. **Create Tool File**
   ```python
   # tools/your_feature_tools.py
   from utils.api_call import http_call_response
   from utils.decorators import mcp_tool_handler
   from utils.http_client import http_client
   from utils.types import ToolResponse


   @mcp_tool_handler(description='Your tool description')
   async def your_tool_function(
       parameter: str,
       workspace: str,
       region: str = '',  # Empty means auto-detect from the workspace
       **kwargs: str,  # Receives token from decorator
   ) -> ToolResponse:
       """Your tool documentation.

       Args:
           parameter: Description of parameter
           workspace: Workspace name (required)
           region: Region (ap1, us1). Auto-detected if not provided

       Returns:
           Tool response
       """
       token = kwargs.get('token')

       return await http_call_response(
           http_client.get,
           region=region,
           workspace=workspace,
           endpoint='/api/your-endpoint/',
           token=token,
           default_message='Failed to call your endpoint',
           params={'param': parameter},
           parameter=parameter,
       )
   ```

   **`**kwargs` is mandatory**: it is where the decorator injects the token, and a tool that omits it fails decoration with a `TypeError` at import time. It never reaches the published input schema—the decorator strips the catch-all from the signature the SDK reads, because the SDK would publish it as a required string field. For the same reason, never forward your own `**kwargs` on to another decorated tool: by then the catch-all holds the resolved credential, and the receiving tool does not accept it as a parameter. `TestCatchAllForwarding` fails the build on the direct form.

   **Note**: Error handling is automatically managed by the `@mcp_tool_handler` decorator—no manual try-except blocks. `http_call_response` runs the request, converts an HTTP error envelope via `unwrap_http_result`, and wraps the payload with `success_response`; trailing kwargs (`parameter` above) are merged into both the error and the success response. Pass the bound `http_client` method from your module so tests can keep patching `tools.<module>.http_client`. Drop to the explicit `http_client` + `unwrap_http_result` + `success_response` sequence only when the result needs post-processing or the error and success responses carry different fields.

2. **Register the Module**

   Registration is an import-time side effect, and imports are driven by the toolset registry. Add the module to `TOOLSET_REGISTRY` in `server.py`:

   ```python
   TOOLSET_REGISTRY: dict[str, str] = {
       ...
       'your-feature': 'your_feature_tools',
   }
   ```

   A module missing from the registry is never imported, so its tools never appear. If the new tool has a read-only counterpart worth exposing as a resource, add a row to the registry table in `tools/resources.py` as well.

3. **Add Tests**
   ```python
   # tests/test_your_feature_tools.py
   import pytest
   from tools.your_feature_tools import your_tool_function


   @pytest.mark.asyncio
   async def test_your_tool_function():
       # Your test implementation
       pass
   ```

   `tests/test_openapi_contract.py` also calls every registered tool with sample arguments. A new endpoint needs a [snapshot refresh](#refreshing-the-alpacon-openapi-snapshot), and a tool that rejects the generic samples needs its own in `TOOL_VALUES`.

4. **Update Documentation**
   - Add to `docs/api-reference.md` with every parameter; `tests/test_doc_signatures.py` fails when the entry and the tool signature differ
   - Add examples to `docs/examples.md`
   - Update README if necessary

### Adding new endpoints

1. **Study Alpacon API Documentation**
2. **Implement in Appropriate Tool Module**
3. **Add Error Handling**
4. **Write Tests**
5. **Update Documentation**

## 📚 Documentation

### Documentation structure

```
docs/
├── README.md              # Main documentation index
├── getting-started.md     # Quick start guide
├── installation.md        # Installation instructions
├── configuration.md       # Configuration guide
├── api-reference.md       # Complete API documentation
├── examples.md            # Usage examples
├── mfa-reauth-flow.md     # MFA re-authentication in remote mode
└── troubleshooting.md     # Common issues and solutions
```

### Writing documentation

- Use clear, concise language
- Include code examples
- Test all examples before submitting
- Update related documentation when adding features

### Documentation style

- Use present tense
- Use active voice when possible
- Include command-line examples with syntax highlighting
- Add cross-references between related sections

## 🐛 Bug reports

When reporting bugs, please include:

1. **Environment Information**:
   - OS and version
   - Python version
   - MCP client being used
   - Alpacon MCP Server version

2. **Steps to Reproduce**:
   - Exact steps to reproduce the issue
   - Expected behavior
   - Actual behavior

3. **Error Messages**:
   - Complete error messages and stack traces
   - Relevant log entries

4. **Configuration**:
   - MCP client configuration (with tokens redacted)
   - Any custom settings

**Bug Report Template:**
```markdown
## Bug Description
Brief description of the bug.

## Environment
- OS: macOS 14.0
- Python: 3.11.5
- MCP Client: Claude Desktop
- Server Version: 1.0.0

## Steps to Reproduce
1. Configure server with...
2. Execute tool with...
3. Observe error...

## Expected Behavior
What should happen.

## Actual Behavior
What actually happens.

## Error Messages
```
Complete error messages here
```

## Additional Context
Any other relevant information.
```

## 💡 Feature requests

Feature requests should include:

1. **Use Case**: Why is this feature needed?
2. **Proposed Solution**: How should it work?
3. **Alternatives**: Other solutions considered
4. **Implementation Ideas**: Technical approach if known

## AI-assisted contributions

You may use AI tools to prepare a contribution, as the maintainers do. Read and test the change yourself before you open the pull request, and answer the review comments on it.

We don't accept contributions from accounts that use AI to repeatedly open pull requests in bulk across open source projects. A maintainer closes such a pull request with a short comment, even when the change itself is correct. The maintainers may then review the change and apply it separately. If we closed yours by mistake, say so in a comment on the pull request and a maintainer will look at it again.

## 🔄 Pull request process

1. **Create Feature Branch**
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. **Make Changes**
   - Follow code style guidelines
   - Add tests for new functionality
   - Update documentation

3. **Test Your Changes**
   ```bash
   # Run tests
   python -m pytest

   # Run linting
   pre-commit run --all-files

   # Check a token against the API
   python main.py test
   ```

4. **Commit Changes**
   ```bash
   git add .
   git commit -m "feat: add your feature description"
   ```

5. **Push and Create PR**
   ```bash
   git push origin feature/your-feature-name
   ```

6. **PR Requirements**
   - [ ] Tests pass
   - [ ] Code follows style guidelines
   - [ ] Documentation updated
   - [ ] CHANGELOG.md updated (if applicable)
   - [ ] PR description explains changes

### PR template

```markdown
## Description
Brief description of changes.

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update

## Testing
- [ ] Tests pass
- [ ] Manual testing completed
- [ ] MCP client integration tested

## Documentation
- [ ] Documentation updated
- [ ] Examples added/updated
- [ ] API reference updated

## Checklist
- [ ] Code follows style guidelines
- [ ] Self-review completed
- [ ] Comments added for complex code
- [ ] No unnecessary console.log or debug prints
```

## 📈 Performance guidelines

### Code performance

- Use async/await for I/O operations
- Implement connection pooling where appropriate
- Cache frequently accessed data
- Use batch operations when possible

### Memory management

- Close resources properly
- Use context managers for file operations
- Avoid memory leaks in long-running sessions

### Error handling

- Use specific exception types
- Provide meaningful error messages
- Include enough context for debugging
- Don't suppress errors without logging

## 🔒 Security guidelines

### Token handling

- Never log or print tokens
- Store tokens securely
- Implement token rotation support
- Validate token permissions

### Input validation

- Validate all user inputs
- Sanitize data before API calls
- Use parameterized queries where applicable
- Implement rate limiting

### Dependencies

- Keep dependencies updated
- Review security advisories
- Check `uv.lock` for known vulnerabilities the way CI does: `uv export --quiet --locked --extra dev --no-emit-project --format requirements-txt -o /tmp/requirements.txt && uvx pip-audit==2.10.1 -r /tmp/requirements.txt --disable-pip`

## 🏷️ Release process

The version comes from the git tag via `hatch-vcs`—there is no version string to edit. Follow semantic versioning (MAJOR.MINOR.PATCH).

1. **Prepare CHANGELOG**
   Keep the `[Unreleased]` heading in place. Draft release notes from the unreleased changes, ready to add to the GitHub Release.

2. **Create and Push Tag**
   ```bash
   # Create an annotated tag on main (replace 1.1.0 with your version)
   git tag -a v1.1.0 -m "Release version 1.1.0"
   git push origin v1.1.0
   ```

   The tag push triggers the `docker` workflow: it builds the Docker image, tags it with the version and `latest`, and deploys to production.

3. **Publish the Release**
   ```bash
   # Create a GitHub Release from your release notes
   gh release create v1.1.0 --notes-file RELEASE_NOTES.md
   ```

   Publishing the release triggers the `publish` workflow, which builds the Python package and publishes it to PyPI.

## 🤝 Community

### Code of conduct

- Be respectful and inclusive
- Help others learn and contribute
- Provide constructive feedback
- Follow project guidelines

### Communication

- Use GitHub issues for bug reports and features
- Use GitHub discussions for questions
- Be patient and helpful with new contributors

## 🙏 Recognition

Contributors will be recognized in:

- README.md contributors section
- CHANGELOG.md release notes
- GitHub contributor insights

Thank you for contributing to Alpacon MCP server!

---

*For questions about contributing, please open a GitHub issue or discussion.*
## How work is tracked and reviewed

The maintainers and their AI agents follow the same conventions on every issue and pull request in
this repository. A comment from a bot or an agent ends with one short line saying what it did, the
rule it followed, and how to undo it. The rule is named in words or links this file, and this
section describes it.

### Issues

- An assignee means someone is working on the issue. Its state is read from the assignee, a linked
  open pull request and GitHub's "blocked by" dependency. There is no status label.
- A comment may carry a hidden marker line (`<!-- alpacax:wt ... -->`) that records a wait or an
  expected finish date. Only markers from maintainers and bots count.
- `good first issue` and `help wanted` mark issues open to outside contributors.
- Report a security problem through a private GitHub security advisory, never in an issue.

### Pull requests

- Describe the change so it stands on its own: what changed, why, and how you verified it.
- WALL-D, our review bot, reviews pull requests from maintainers alongside people. Its commit
  status `walld/review` says where the review stands:

  | Status | Meaning |
  | --- | --- |
  | success, `reviewed <sha>: ...` | Approved at that commit, including `cleared by <maintainer>` after a hold |
  | success, `skipped: ...` | Not reviewed by WALL-D, for example a pull request from an outside contributor; a maintainer reviews it |
  | failure, `reviewed <sha>: ...` or `held: ...` | Findings to fix. They are review threads, or kept for maintainers when they cannot be shown publicly |
  | pending, `reviewing: ...` or `queued: ...` | The review is running or waiting its turn |
  | pending, `awaiting-request: ...` | Comment `@alpacax-wall-d review` to request a review |
  | pending, `author-questions: ...` | Answer the questions in the review |
  | pending, `human-hold: ...` | A maintainer has to approve the current commit |
  | pending, `reviewed <sha>: approves after ...` | Reviewed; approval waits for a paired pull request |
  | error, `failed: ...` or `not reviewed: ...` | The review did not run; a maintainer reruns it |

- The labels `needs-author-fix`, `needs-author-answer` and `needs-maintainer-approval` show whose
  turn it is. Only WALL-D sets them.
