"""Local immutable JSON records bound to the existing execution ledger."""
import json,os,uuid
from . import checkpoints,policies
from .common import Denied,bounded_json,digest,safe_path,redact_object


def store(app,collection,value):
    app.controls.check();identifier=uuid.uuid4().hex;value=redact_object(dict(value,id=identifier))
    path=safe_path(app.directory,collection+'/'+identifier+'.json',write=True);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x',encoding='utf-8') as stream:json.dump(value,stream,ensure_ascii=True,sort_keys=True);stream.flush();os.fsync(stream.fileno())
    receipt=app.ledger.append(collection+'_created',dict(id=identifier,run=value['run'],document_sha256=digest(path)))
    return dict(value,receipt=receipt)


def load(app,collection,identifier):
    checkpoints.identifier(identifier);path=safe_path(app.directory,collection+'/'+identifier+'.json');app.ledger.verify()
    witnesses=[e for e in app.ledger.events() if e['payload']['kind']==collection+'_created' and e['payload']['data'].get('id')==identifier]
    if len(witnesses)!=1 or not path.is_file() or digest(path)!=witnesses[0]['payload']['data']['document_sha256']:raise Denied('RECORD_CORRUPT','Local document does not match its unique ledger receipt')
    value=bounded_json(path,8388608)
    if value.get('id')!=identifier or value.get('run')!=witnesses[0]['payload']['data']['run']:raise Denied('RECORD_CORRUPT','Local document identity differs from its receipt')
    policies.require(app,value['run'],'read');return dict(value,receipt=dict(seq=witnesses[0]['seq'],hash=witnesses[0]['hash']))


def listing(app,collection,run=None):
    app.ledger.verify()
    if run is not None:policies.require(app,run,'read')
    events=[e for e in app.ledger.events() if e['payload']['kind']==collection+'_created' and (run is None or e['payload']['data']['run']==run)]
    return [dict(e['payload']['data'],receipt=dict(seq=e['seq'],hash=e['hash'])) for e in events[-200:]]
