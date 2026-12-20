"""Run the embedded UI on two disposable loopback nodes (Windows or Linux).

Use Python 3.11+, Node 22.12+ and an optional Playwright installation visible
to Node (e.g. set NODE_PATH to its node_modules). Install Chromium via
Playwright or set CHANNEL=msedge for an installed Edge, then run
python -B .github/management_runtime_ui.py --binary <web-ui executable>
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile

import management_runtime as runtime


def exercise(binary, root, cleanup):
    if os.name == 'nt':
        from management_runtime_windows import Runner, Server
        runner = Runner(binary, root, None, None)
    else:
        runner = runtime.Runner(binary, root)
        Server = runtime.Server
    authority = root / 'authority'
    roots = runner.json('authority', 'setup', 'authority', '--output', authority)
    with ExitStack() as reserved:
        nodes = []
        for name in ('Manager', 'Child'):
            admin, node = (reserved.enter_context(socket.socket()) for _ in range(2))
            for listener in (admin, node):
                listener.bind(('127.0.0.1', 0))
            port = admin.getsockname()[1]
            address = '127.0.0.1:%d' % port
            peer = '127.0.0.1:%d' % node.getsockname()[1]
            origin = 'https://' + peer
            prepared, signed, launch = (root / (name + suffix) for suffix in ('', '-signed', '-launch'))
            password = secrets.token_urlsafe(32)
            report = runner.json('prepare', 'setup', 'prepare', '--output', prepared,
                '--authority-public', authority / 'public.json', '--authority-sha256', roots['public_sha256'],
                '--name', name, '--administrator', 'runtime-admin', '--password-stdin',
                '--admin-origin', 'https://' + address, '--node-origin', origin,
                password=(password + '\n').encode())
            runner.run('sign', 'setup', 'sign', '--authority', authority,
                       '--request', prepared / 'public.json', '--output', signed)
            runner.run('plan', 'setup', 'plan', '--prepared', prepared, '--response', signed,
                       '--output', launch, '--admin-bind', address, '--node-bind', peer)
            nodes.append(dict(name=name, id=report['node_id'], state=prepared / 'state',
                              launch=launch, origin=origin, password=password, port=port, peer=peer))

    manager, child = nodes
    for local, remote in ((manager, child), (child, manager)):
        runner.run('register', 'peers', 'register', '--data-dir', local['state'],
                   '--node-id=' + remote['id'], '--name', remote['name'], '--server-name', '127.0.0.1',
                   '--ca', authority / 'node-ca.pem', '--certificate', remote['launch'] / 'node.pem')
    runner.run('grant', 'owner', 'grant', '--data-dir', child['state'],
               '--controller-node-id=' + manager['id'], '--expected-epoch', '1')
    for node in nodes:
        launch = node['launch']
        server = Server(runner, launch, 1, node['port'])
        cleanup.callback(server.close)
        if os.name == 'nt':
            # Keep a handle to the actual disposable server, without a shell or shared console signals.
            prepared = node['state'].parent
            address = '127.0.0.1:%d' % node['port']
            server.process = subprocess.Popen([binary, 'manage', 'serve', '--data-dir', node['state'],
                '--bind', address, '--public-origin', 'https://' + address, '--tls-cert', launch / 'admin.pem',
                '--tls-key', prepared / 'admin.key', '--node-bind', node['peer'], '--node-origin', node['origin'],
                '--node-ca', launch / 'node-ca.pem', '--node-cert', launch / 'node.pem',
                '--node-key', prepared / 'node.key'], env=runner.environment, stdin=subprocess.DEVNULL,
                stdout=server.log, stderr=server.log)
        else:
            server.start()
        server.ready(str(launch / 'admin-ca.pem'))
    fixture = dict(port=manager['port'], password=manager['password'], child=child['id'], origin=child['origin'])
    subprocess.run(['node', Path(__file__).with_suffix('.cjs')], input=json.dumps(fixture).encode(), check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='vproxy-ui-') as temp, ExitStack() as cleanup:
        exercise(binary, Path(temp), cleanup)
