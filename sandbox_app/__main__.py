import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'vendor'))
from .common import ROOT,Denied,redact

def main():
    parser=argparse.ArgumentParser(description='Offline GPU coding-agent security sandbox')
    parser.add_argument('--data',default=str(ROOT/'data'),help='Local state directory outside the source repository')
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('configure');p.add_argument('--python',required=True);p.add_argument('--manifest',required=True)
    sub.add_parser('doctor')
    p=sub.add_parser('serve');p.add_argument('--port',type=int,default=8790)
    p=sub.add_parser('scan');p.add_argument('repository')
    p=sub.add_parser('create');p.add_argument('repository')
    sub.add_parser('status');sub.add_parser('verify');sub.add_parser('repair-mirror')
    sub.add_parser('checkpoints')
    p=sub.add_parser('checkpoint');p.add_argument('run_id');p.add_argument('--label',default='')
    p=sub.add_parser('restore');p.add_argument('checkpoint_id')
    p=sub.add_parser('recover');p.add_argument('run_id')
    p=sub.add_parser('changes');p.add_argument('run_id');p.add_argument('checkpoint_id');p.add_argument('--review',action='store_true')
    for name in ('patch-plan','patch-apply','suite'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('input',help='Actual bounded JSON file with changes or command vectors')
        if name=='patch-apply':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('suite-report');p.add_argument('suite_id')
    p=sub.add_parser('import-graph');p.add_argument('run_id');p.add_argument('--entry')
    p=sub.add_parser('ask-related');p.add_argument('run_id');p.add_argument('entry');p.add_argument('question')
    p=sub.add_parser('dependencies');p.add_argument('run_id')
    for name in ('release-plan','release-create'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('checkpoint_id');p.add_argument('suite_id')
        if name=='release-create':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('release-check');p.add_argument('release_id');p.add_argument('--file')
    p=sub.add_parser('release-export');p.add_argument('release_id');p.add_argument('output')
    for name in ['files','read','write','check','run','ask','agent','wheel-plan','wheel-install']:
        p=sub.add_parser(name);p.add_argument('run_id')
        if name in {'read','write','wheel-plan','wheel-install'}: p.add_argument('path')
        if name=='write': p.add_argument('--file',required=True,help='Actual UTF-8 input file')
        if name in {'check','run'}: p.add_argument('argv',nargs=argparse.REMAINDER)
        if name in {'ask','agent'}: p.add_argument('question')
        if name=='ask':p.add_argument('--path',action='append',default=[])
        if name=='agent': p.add_argument('--steps',type=int,default=4)
        if name.startswith('wheel-'): p.add_argument('--allowlist',required=True)
    args=parser.parse_args();app=None;exitcode=0
    try:
        if args.command=='configure':
            from .runtime import configure
            result=configure(args.python,args.manifest)
        elif args.command=='doctor':
            from .runtime import doctor
            result=doctor(args.data);exitcode=0 if result['ready'] else 2
        elif args.command=='scan':
            from .scanner import scan
            result=scan(args.repository);exitcode=2 if result['quarantined'] else 0
        elif args.command=='serve':
            from .web import serve
            serve(args.data,args.port);return
        elif args.command=='repair-mirror':
            from .audit import Ledger
            # Explicitly rebuild only the derived mirror, after validating SQLite independently.
            ledger=object.__new__(Ledger);ledger.root=Path(args.data);ledger.path=ledger.root/'audit.sqlite';ledger.mirror=ledger.root/'audit.jsonl'
            from .locking import FileLock
            import threading
            ledger.lock=threading.RLock();ledger.filelock=FileLock(ledger.root/'audit.lock')
            with ledger.filelock.acquire():result=ledger.verify(require_mirror=False);ledger.export();result['mirror_repaired']=True
        else:
            from .engine import App
            app=App(args.data);c=args.command
            if c=='create': result=app.create(args.repository)
            elif c=='status': result=app.status()
            elif c=='verify': result=app.ledger.verify()
            elif c=='checkpoint':result=app.checkpoint(args.run_id,args.label)
            elif c=='checkpoints':result=dict(checkpoints=app.checkpoint_list())
            elif c=='restore':result=app.restore(args.checkpoint_id)
            elif c=='recover':result=app.recover(args.run_id)
            elif c=='changes':result=app.change_report(args.run_id,args.checkpoint_id,args.review)
            elif c in {'patch-plan','patch-apply','suite'}:
                from .common import bounded_json
                supplied=bounded_json(args.input,65536)
                if c=='patch-plan':result=app.patch_plan(args.run_id,supplied)
                elif c=='patch-apply':result=app.patch_apply(args.run_id,supplied,args.expected_plan)
                else:result=app.isolated_suite(args.run_id,supplied)
            elif c=='suite-report':result=app.suite_report(args.suite_id)
            elif c=='import-graph':result=app.import_graph(args.run_id,args.entry)
            elif c=='ask-related':result=app.related_question(args.run_id,args.entry,args.question)
            elif c=='dependencies':result=app.dependency_inventory(args.run_id)
            elif c=='release-plan':result=app.release_plan(args.run_id,args.checkpoint_id,args.suite_id)
            elif c=='release-create':result=app.release_create(args.run_id,args.checkpoint_id,args.suite_id,args.expected_plan)
            elif c=='release-check':result=app.release_check(args.release_id,args.file)
            elif c=='release-export':result=app.release_export(args.release_id,args.output)
            elif c=='files': result=app.files(args.run_id)
            elif c=='read': result=app.read(args.run_id,args.path)
            elif c=='write': result=app.write(args.run_id,args.path,Path(args.file).read_text(encoding='utf-8-sig'))
            elif c in {'check','run'}: result=app.command(args.run_id,args.argv[1:] if args.argv[:1]==['--'] else args.argv,execute=c=='run')
            elif c=='ask': result=app.question(args.run_id,args.question,args.path)
            elif c=='agent': result=app.agent(args.run_id,args.question,args.steps)
            else: result=app.wheel(args.run_id,args.path,args.allowlist,install=c=='wheel-install')
            if result.get('allowed') is False or result.get('passed') is False or result.get('consistent') is False: exitcode=2
        print(json.dumps(result,indent=2,ensure_ascii=True))
    except (Denied,ValueError,OSError,KeyError) as e:
        print(json.dumps(dict(error=redact(str(e)),code=getattr(e,'code','ERROR'))));exitcode=2
    finally:
        if app: app.close()
    raise SystemExit(exitcode)

if __name__=='__main__': main()
