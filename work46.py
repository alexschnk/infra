"""Bounded initial SSH recovery; run only by the authorized provider operator.

No agent restart, key replacement, firewall flush or claim of SSH acceptance.
The source below is an HTTPS-observed candidate, NOT a proven static SSH IP.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import uuid

SOURCE = '185.206.167.118'
PUBLIC = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILAFCLa4IQokp5n4UWctyJ6TlJhlf4HXwNlcwccvoeVD'
TAG = 'WORK46 operator SSH 20261221'
ROOT = Path('/var/lib/work-pilot-node')
OWNED = {'work46_staging': 'WORK Issue46 owned closed staging',
         'work_pilot': 'work-window:5bad6d3c-042e-4b86-949c-ea7b9a1fa01f'}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def run(args, data=None):
    r = subprocess.run(args, input=data, capture_output=True, timeout=20,
                       env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    require(r.returncode == 0, 'COMMAND_FAILED_' + Path(args[0]).name)
    return r.stdout


def safe(path, private=False):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and
            not s.st_mode & (0o077 if private else 0o022), 'UNSAFE_FILE_' + path.name)
    for parent in path.parents:
        s = parent.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
                'UNSAFE_PARENT')
    return path.read_bytes()


def targets(rows):
    tables = {(r['table']['family'], r['table']['name']): r['table']
              for r in rows if 'table' in r}
    require(not any(r.get('rule', {}).get('comment') == TAG for r in rows),
            'PREVIOUS_ATTEMPT_REQUIRES_REVIEW')
    result = []
    for row in rows:
        c = row.get('chain', {})
        if c.get('hook') not in ('input', 'output', 'ingress', 'prerouting'):
            continue
        if c.get('type') != 'filter':
            continue
        table = tables.get((c.get('family'), c.get('table')), {})
        require(c.get('family') == 'inet' and c.get('table') in OWNED and
                table.get('comment') == OWNED[c['table']] and
                c.get('hook') in ('input', 'output') and c.get('name') == c['hook'],
                'UNKNOWN_FILTER_REQUIRES_OPERATOR_REVIEW')
        result.append((c['table'], c['name']))
    return result


def rules(chains):
    return ''.join('insert rule inet ' + t + ' ' + c + ' ' +
                   ('ip saddr ' + SOURCE + ' tcp dport 22' if c == 'input' else
                    'ip daddr ' + SOURCE + ' tcp sport 22 ct state established') +
                   ' accept comment "' + TAG + '"\n' for t, c in chains).encode()


def main():
    os.umask(0o077)
    require(os.geteuid() == 0, 'ROOT_REQUIRED')
    addresses = json.loads(run(['ip', '-j', '-4', 'address', 'show']))
    require(any(a.get('local') == '80.66.72.65' for i in addresses
                for a in i.get('addr_info', [])), 'WRONG_VPS')
    wg = ROOT / 'wg.key'
    transport = ROOT / 'transport.pem'
    ledger = ROOT / 'ledger.json'
    originals = {p: safe(p, True) for p in (wg, transport, ledger)}
    require(run(['wg', 'pubkey'], originals[wg]).decode().strip() ==
            'dXwVgaxAAlixgRRg8t1AkDTHNBzRuJ/NGZhFCgAW4Eg=', 'WRONG_WG_IDENTITY')
    require(hashlib.sha256(run(['openssl', 'pkey', '-pubout', '-outform', 'DER',
                                '-in', str(transport)])).hexdigest() ==
            '83e487658112326266c1cfc9f6ded3e2902991575ed306aad70d464702560473',
            'WRONG_TRANSPORT_IDENTITY')
    run(['/usr/sbin/sshd', '-t'])
    ssh = run(['/usr/sbin/sshd', '-T', '-C', 'user=root,addr=' + SOURCE + ',host=' + SOURCE]).decode().splitlines()
    for line in ('passwordauthentication no', 'kbdinteractiveauthentication no',
                 'pubkeyauthentication yes', 'strictmodes yes', 'forcecommand none',
                 'authorizedkeyscommand none', 'port 22'):
        require(line in ssh, 'SSH_POLICY_REVIEW_REQUIRED')
    require(any(x in ssh for x in ('permitrootlogin prohibit-password',
                                   'permitrootlogin without-password')), 'ROOT_POLICY_REVIEW')
    require(any(x in ssh for x in ('authorizedkeysfile .ssh/authorized_keys',
                                   'authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2')),
            'AUTHORIZED_KEYS_PATH_REVIEW')
    directory = Path('/root/.ssh')
    s = directory.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o077,
            'ROOT_SSH_DIRECTORY_REVIEW')
    auth = directory / 'authorized_keys'
    before = safe(auth, True) if auth.exists() else b''
    line = ('from="' + SOURCE + '/32",restrict ' + PUBLIC + ' WORK46-owner-admin\n').encode()
    matches = [x for x in before.splitlines() if PUBLIC.split()[1].encode() in x.split()]
    require(not matches or matches == [line.rstrip(b'\n')], 'EXISTING_KEY_OPTIONS_REVIEW')
    snapshot = run(['nft', '-j', 'list', 'ruleset'])
    chains = targets(json.loads(snapshot)['nftables'])
    batch = rules(chains)
    if batch:
        run(['nft', '-c', '-f', '-'], batch)
    backup = ROOT / ('operator-ssh-backup-' + uuid.uuid4().hex)
    backup.mkdir(mode=0o700)
    for name, raw in (('authorized_keys.before', before), ('nft.before.json', snapshot)):
        p = backup / name
        p.write_bytes(raw)
        p.chmod(0o600)
        require(safe(p, True) == raw, 'BACKUP_READBACK_FAILED')
    changed = False
    try:
        if not matches:
            new = before + (b'\n' if before and not before.endswith(b'\n') else b'') + line
            tmp = directory / ('.work46-' + uuid.uuid4().hex)
            tmp.write_bytes(new)
            tmp.chmod(0o600)
            os.replace(tmp, auth)
            changed = True
        if batch:
            run(['nft', '-f', '-'], batch)
        after = json.loads(run(['nft', '-j', 'list', 'ruleset']))['nftables']
        require(sum(r.get('rule', {}).get('comment') == TAG for r in after) == len(chains),
                'FIREWALL_READBACK_FAILED')
        require(line.rstrip(b'\n') in safe(auth, True).splitlines(), 'KEY_READBACK_FAILED')
        run(['systemctl', 'start', 'ssh.service'])
        require(all(safe(p, True) == raw for p, raw in originals.items()), 'KEY_OR_LEDGER_CHANGED')
        print('WORK46_SSH_CONFIGURED_NOT_LOGIN_VERIFIED source=' + SOURCE + '/32')
        print('Persistence NOT_CONFIGURED until actual SSH login and agent firewall review')
        print('Backup=' + str(backup))
        print(run(['ssh-keygen', '-lf', '/etc/ssh/ssh_host_ed25519_key.pub']).decode().strip())
        for unit in ('work46-node-week-close.timer', 'work46-node-week-close.service',
                     'work46-staging-firewall.service', 'work-pilot-agent.service'):
            print(unit)
            print(run(['systemctl', 'show', unit, '-p', 'LoadState', '-p', 'ActiveState',
                       '-p', 'UnitFileState', '-p', 'Result', '-p', 'ExecMainExitTimestamp']).decode())
        print('WG_INTERFACES=' + run(['wg', 'show', 'interfaces']).decode().strip())
    except Exception:
        rows = json.loads(run(['nft', '-j', '-a', 'list', 'ruleset']))['nftables']
        for row in rows:
            r = row.get('rule', {})
            if r.get('comment') == TAG:
                run(['nft', 'delete', 'rule', r['family'], r['table'], r['chain'],
                     'handle', str(r['handle'])])
        if changed:
            # Keep unrelated concurrent authorized_keys changes: remove only our exact line.
            current = safe(auth, True)
            auth.write_bytes(b''.join(x for x in current.splitlines(keepends=True) if x != line))
            auth.chmod(0o600)
        raise


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('WORK46_SSH_STOPPED ' + str(error))
        raise SystemExit(1)
