"""Propose model spending for an existing owned task and review it in native PAM."""

import argparse
import getpass
import os
import secrets
import sys

from mano_protocol.actions import identifier, model_budget_args

from .approve import approve, rpc, task_approval_ack


def budget_packet(prompt_id, request_key, args):
    limits = model_budget_args(args)
    return (b'\x01\x0b' + identifier(prompt_id).encode('ascii')
            + identifier(request_key).encode('ascii')
            + limits['money_micro_usd'].to_bytes(8, 'big') + limits['tokens'].to_bytes(4, 'big'))


def main():
    parser = argparse.ArgumentParser(description='Review a model budget for an existing task')
    parser.add_argument('prompt_id')
    parser.add_argument('--money-micro-usd', type=int, required=True)
    parser.add_argument('--tokens', type=int, required=True)
    parser.add_argument('--request-key',
                        help='Reuse the printed key after an uncertain acknowledgement')
    options = parser.parse_args()
    try:
        if (sys.platform != 'linux' or os.getuid() < 1000
                or not os.isatty(0) or not os.isatty(1)):
            raise PermissionError('Native human Linux TTY required')
        args = model_budget_args(dict(money_micro_usd=options.money_micro_usd,
                                      tokens=options.tokens))
        key = identifier(options.request_key) if options.request_key else secrets.token_hex(16)
        packet = budget_packet(options.prompt_id, key, args)
        print('Request key: ' + key, flush=True)
        result = task_approval_ack(rpc(packet), options.prompt_id)
        pending = result['approval']
        if pending['state'] == 'approved':
            print('Budget approval already recorded.')
        elif approve(pending['approval_id'], expected=dict(
            task_id=result['task_id'], capability='model.set_budget', args=args,
        )):
            print('Task model budget approved. Model disclosure requires separate approval.')
        else:
            print('Budget approval cancelled.')
        return 0
    except (OSError, ValueError, EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print('Budget request denied or acknowledgement uncertain. No automatic retry.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
