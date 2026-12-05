"""Strict read-only task journal client for the protected native human channel."""

from mano_protocol.actions import Capability, identifier

from .approve import rpc
from .intake import parse

ACTION_STATES = {'intent', 'executing', 'done', 'failed', 'unknown'}
APPROVAL_STATES = {'pending', 'approved', 'expired', 'revoked'}
CONTROLLER_STATES = {
    'claimed': 'Checking the request',
    'awaiting_model_grant': 'Waiting for model disclosure approval',
    'model_queued': 'Model request queued',
    'model_running': 'Waiting for the model response',
    'awaiting_grant': 'Waiting for action approval',
    'queued': 'Action queued',
    'running': 'Action running',
    'verifying': 'Waiting for independent verification',
    'completed': 'Action verified',
    'failed': 'Action failed',
    'model_failed': 'Model request failed',
    'unknown_effect': 'Action outcome uncertain',
    'model_unknown_effect': 'Model request outcome uncertain',
    'controller_uncertain': 'Controller outcome uncertain',
    'read_ready': 'Workspace read ready',
    'write_published': 'Workspace write published',
    'package_plan_ready': 'Package forecast ready',
    'stopped': 'Stopped by Emergency Stop',
}
WORKFLOW_STATES = {
    'ready': 'ready',
    'awaiting_grant': 'waiting for approval',
    'queued': 'queued',
    'running': 'running',
    'needs_verification': 'waiting for independent verification',
    'verified': 'verified',
    'failed': 'failed',
    'unexpected_outcome': 'stopped after an unexpected result',
    'unknown_effect': 'paused because the effect is uncertain',
    'revoked': 'stopped because authorization was revoked',
}


def packet(prompt_id):
    return b'\x01\x07' + identifier(prompt_id).encode('ascii')


def parse_snapshot(value, expected):
    fields = {'prompt', 'action_count', 'actions', 'approvals'}
    allowed = fields | {'workflow', 'controller'}
    if not isinstance(value, dict) or not fields <= set(value) <= allowed:
        raise ValueError('Invalid human task snapshot')
    prompt = parse(value['prompt'], expected)
    count, actions, approvals = value['action_count'], value['actions'], value['approvals']
    if (type(count) is not int or count < 0 or not isinstance(actions, list)
            or len(actions) != min(count, 16) or not isinstance(approvals, list)
            or len(approvals) > 64 or (prompt['task_id'] is None and (count or approvals))):
        raise ValueError('Invalid bounded task journal')
    seen = set()
    for item in actions:
        if not isinstance(item, dict) or set(item) != {
                'action_id', 'capability', 'state', 'effect_verified'}:
            raise ValueError('Unexpected action status fields')
        identifier(item['action_id'])
        Capability(item['capability'])
        if (not isinstance(item['state'], str) or item['state'] not in ACTION_STATES
                or type(item['effect_verified']) is not bool or item['action_id'] in seen
                or (item['effect_verified'] and item['state'] != 'done')):
            raise ValueError('Invalid action state or verification')
        seen.add(item['action_id'])
    seen = set()
    for item in approvals:
        if not isinstance(item, dict) or set(item) != {'approval_id', 'capability', 'state'}:
            raise ValueError('Unexpected approval status fields')
        identifier(item['approval_id'])
        Capability(item['capability'])
        if (not isinstance(item['state'], str) or item['state'] not in APPROVAL_STATES
                or item['approval_id'] in seen):
            raise ValueError('Invalid approval state')
        seen.add(item['approval_id'])
    result = dict(prompt=prompt, action_count=count, actions=[dict(a) for a in actions],
                  approvals=[dict(a) for a in approvals])
    if 'controller' in value:
        phase = value['controller']
        if (prompt['task_id'] is None or not isinstance(phase, str)
                or phase not in CONTROLLER_STATES):
            raise ValueError('Invalid controller progress')
        result['controller'] = phase
    if 'workflow' in value:
        workflow = value['workflow']
        if (prompt['task_id'] is None or not isinstance(workflow, dict)
                or set(workflow) != {'state', 'step', 'total_steps'}
                or not isinstance(workflow['state'], str)
                or workflow['state'] not in WORKFLOW_STATES
                or type(workflow['step']) is not int or type(workflow['total_steps']) is not int
                or not 2 <= workflow['total_steps'] <= 8
                or not 1 <= workflow['step'] <= workflow['total_steps']
                or (workflow['state'] in {'needs_verification', 'verified'}
                    and workflow['step'] != workflow['total_steps'])):
            raise ValueError('Invalid recorded workflow progress')
        result['workflow'] = dict(workflow)
    return result


def read_task_status(prompt_id):
    result = rpc(packet(prompt_id))
    if not isinstance(result, dict) or result.get('ok') is not True:
        raise ValueError('Task status unavailable')
    return parse_snapshot(result.get('snapshot'), prompt_id)
