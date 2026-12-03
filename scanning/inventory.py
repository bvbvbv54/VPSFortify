"""Dependency inventory without executing scanner code or reading private reports."""
import json
import shutil
import textwrap

from common import ROOT, REGISTRY, compatible
from manage import binary, paths


def inventory():
    records = paths()
    result = []
    for name, entry in REGISTRY.items():
        executable = binary(name)
        receipt = records.get(name, {})
        version = (ROOT / 'VERSION').read_text().strip() if name == 'native' else receipt.get('version')
        present = executable is not None
        status = 'available' if name == 'native' else 'installed-unverified' if present else 'not-installed'
        compatibility = ('recorded-version-in-range' if compatible(name, version) else 'unsupported-version') if version else 'not-measured'
        if present and compatibility == 'unsupported-version':
            status = 'unsupported'
        result.append(dict(entry, name=name, engine=name, status=status, version=version,
                           version_source='release' if name == 'native' else 'installer-receipt' if version else 'not-probed',
                           binary=executable, managed=bool(receipt),
                           compatibility=compatibility,
                           integration='native' if name == 'native' else 'experimental',
                           modes=['native-quick'] if name == 'native' else entry['modes'],
                           required_privileges='ordinary user; protected observations may be incomplete' if name == 'native' else 'administrator-approved fixed policy; dedicated restricted worker',
                           policy_status='not-inspected',
                           database_freshness='not-applicable' if entry['database'] == 'none' else 'not-inspected',
                           last_execution_status='not-inspected',
                           limitation='Inventory does not run engine code, inspect private reports or establish effective job readiness. Use security show and security report JOB.'))
    return result


def render(records, fmt):
    if fmt == 'json':
        return json.dumps(records, indent=2)
    width = max(32, min(120, shutil.get_terminal_size((88, 24)).columns))
    lines = ['VPSFortify scanner registry', '']
    for item in records:
        text = f"{item['name']:<9} {item['status']}  {item.get('version') or 'version unknown'}"
        lines.extend(textwrap.wrap(text, width, subsequent_indent='  '))
        lines.extend(textwrap.wrap('  ' + item['purpose'], width, subsequent_indent='  '))
        lines.extend(textwrap.wrap(f"  {item['integration']}; minimum memory {item['minimum_memory_mb']} MiB; data: {item['database']}", width, subsequent_indent='  '))
    lines.append('')
    lines.extend(textwrap.wrap('Installed does not mean enabled. Versions are release/installer metadata; '
                              'policy, data freshness and last run are not inspected here. '
                              'Use --format json for the complete registry.', width))
    return '\n'.join(lines)
