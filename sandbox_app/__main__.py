import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'vendor'))
from .common import ROOT,Denied,redact

ASSURANCE_COMMANDS={'workspace-contract','contract-set','contract-check','acceptance-plan','acceptance-run','acceptance-report','acceptance-compare','recipe-create','recipe','recipes','recipe-plan','recipe-run','agent-experiment-plan','agent-experiment','agent-experiment-report','api-diff','api-diff-report','mutation-plan','mutation-run','mutation-report'}


def live_assurance(args):
    from .client import Client
    from .common import bounded_json
    client=Client(args.port,timeout=300);command=args.command
    def supplied():return bounded_json(args.input,65536 if command=='contract-set' else 32768)
    handlers={
        'workspace-contract':lambda:client.workspace_contract(args.run_id),
        'contract-set':lambda:client.set_workspace_contract(args.run_id,supplied(),args.expected_revision),
        'contract-check':lambda:client.check_workspace_contract(args.run_id),
        'acceptance-plan':lambda:client.acceptance_plan(args.run_id,supplied()),
        'acceptance-run':lambda:client.acceptance_run(args.run_id,supplied(),args.expected_plan),
        'acceptance-report':lambda:client.acceptance_report(args.report_id),
        'acceptance-compare':lambda:client.acceptance_compare(args.baseline,args.candidate,args.review),
        'recipe-create':lambda:client.create_acceptance_recipe(args.run_id,args.title,supplied()),
        'recipe':lambda:client.acceptance_recipe(args.recipe_id),
        'recipes':lambda:dict(recipes=client.acceptance_recipes(args.run)),
        'recipe-plan':lambda:client.recipe_plan(args.run_id,args.recipe_id),
        'recipe-run':lambda:client.run_recipe(args.run_id,args.recipe_id,args.expected_plan),
        'agent-experiment-plan':lambda:client.agent_experiment_plan(args.run_id,args.question,supplied(),args.steps),
        'agent-experiment':lambda:client.agent_experiment(args.run_id,args.question,supplied(),args.expected_plan,args.steps),
        'agent-experiment-report':lambda:client.agent_experiment_report(args.report_id),
        'api-diff':lambda:client.api_diff(args.run_id,args.checkpoint_id,args.path,args.include_private,args.review),
        'api-diff-report':lambda:client.api_diff_report(args.report_id),
        'mutation-plan':lambda:client.mutation_plan(args.run_id,args.question,args.target,supplied(),args.mutants),
        'mutation-run':lambda:client.mutation_run(args.run_id,args.question,args.target,supplied(),args.expected_plan,args.mutants),
        'mutation-report':lambda:client.mutation_report(args.report_id),
    }
    return handlers[command]()

def main():
    parser=argparse.ArgumentParser(description='Offline GPU coding-agent security sandbox')
    parser.add_argument('--data',default=None,help='Local state directory outside the source repository')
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
    for name in ('findings','sarif'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('--output');p.add_argument('--fail-on',choices=['LOW','MEDIUM','HIGH','CRITICAL'])
    p=sub.add_parser('scan-delta');p.add_argument('run_id');p.add_argument('checkpoint_id');p.add_argument('--review',action='store_true');p.add_argument('--output');p.add_argument('--fail-on',choices=['LOW','MEDIUM','HIGH','CRITICAL'])
    p=sub.add_parser('search');p.add_argument('run_id');p.add_argument('query');p.add_argument('--glob',action='append');p.add_argument('--ignore-case',action='store_true');p.add_argument('--limit',type=int,default=100)
    p=sub.add_parser('explain-finding');p.add_argument('run_id');p.add_argument('finding_id')
    for name in ('verification-plan','verification-run'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('input');p.add_argument('--repetitions',type=int,default=2)
        if name=='verification-run':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('verification-report');p.add_argument('verification_id')
    p=sub.add_parser('suite-compare');p.add_argument('baseline');p.add_argument('candidate');p.add_argument('--review',action='store_true')
    p=sub.add_parser('policy');p.add_argument('run_id')
    p=sub.add_parser('policy-set');p.add_argument('run_id');p.add_argument('input');p.add_argument('--expected-revision',type=int,required=True)
    p=sub.add_parser('symbols');p.add_argument('run_id')
    p=sub.add_parser('symbol');p.add_argument('run_id');p.add_argument('symbol_id')
    p=sub.add_parser('read-range');p.add_argument('run_id');p.add_argument('path');p.add_argument('--start',type=int,default=1);p.add_argument('--end',type=int);p.add_argument('--sha256')
    for name in ('context','ask-focused'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('question');p.add_argument('--path',action='append')
    p=sub.add_parser('tests');p.add_argument('run_id')
    for name in ('test-plan','test-run'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('input',help='JSON object with actual changed_paths and optional discovered selectors')
        if name=='test-run':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('test-impact');p.add_argument('run_id');p.add_argument('checkpoint_id')
    p=sub.add_parser('test-report');p.add_argument('report_id')
    p=sub.add_parser('propose-change');p.add_argument('run_id');p.add_argument('question');p.add_argument('--target',action='append',required=True);p.add_argument('--path',action='append');p.add_argument('--allow-deletions',action='store_true')
    p=sub.add_parser('proposal');p.add_argument('proposal_id')
    p=sub.add_parser('proposals');p.add_argument('--run')
    for name in ('proposal-apply','change-experiment'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('proposal_id');p.add_argument('--expected-plan',required=True)
        if name=='change-experiment':p.add_argument('input',help='JSON list of actual guarded verification commands')
    p=sub.add_parser('experiment-report');p.add_argument('report_id')
    p=sub.add_parser('repair-proposal');p.add_argument('experiment_id');p.add_argument('question');p.add_argument('--target',action='append')
    p=sub.add_parser('source-track');p.add_argument('run_id');p.add_argument('--checkpoint')
    p=sub.add_parser('source-refresh-plan');p.add_argument('run_id')
    p=sub.add_parser('source-refresh');p.add_argument('run_id');p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('source-refresh-report');p.add_argument('report_id')
    p=sub.add_parser('suite-artifacts');p.add_argument('suite_id')
    p=sub.add_parser('artifact-capture');p.add_argument('suite_id');p.add_argument('input',help='JSON list of actual eligible output paths');p.add_argument('--expected-inventory',required=True)
    p=sub.add_parser('artifact-report');p.add_argument('capture_id')
    p=sub.add_parser('artifact-export');p.add_argument('capture_id');p.add_argument('path');p.add_argument('output')
    p=sub.add_parser('artifact-ask');p.add_argument('capture_id');p.add_argument('question');p.add_argument('--path',action='append',required=True)
    p=sub.add_parser('workspace-contract');p.add_argument('run_id')
    p=sub.add_parser('contract-set');p.add_argument('run_id');p.add_argument('input');p.add_argument('--expected-revision',type=int,required=True)
    p=sub.add_parser('contract-check');p.add_argument('run_id')
    for name in ('acceptance-plan','acceptance-run'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('input')
        if name=='acceptance-run':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('acceptance-report');p.add_argument('report_id')
    p=sub.add_parser('acceptance-compare');p.add_argument('baseline');p.add_argument('candidate');p.add_argument('--review',action='store_true')
    p=sub.add_parser('recipe-create');p.add_argument('run_id');p.add_argument('input');p.add_argument('--title',required=True)
    p=sub.add_parser('recipe');p.add_argument('recipe_id')
    p=sub.add_parser('recipes');p.add_argument('--run')
    for name in ('recipe-plan','recipe-run'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('recipe_id')
        if name=='recipe-run':p.add_argument('--expected-plan',required=True)
    for name in ('agent-experiment-plan','agent-experiment'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('question');p.add_argument('input');p.add_argument('--steps',type=int,default=4)
        if name=='agent-experiment':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('agent-experiment-report');p.add_argument('report_id')
    p=sub.add_parser('api-diff');p.add_argument('run_id');p.add_argument('checkpoint_id');p.add_argument('--path',action='append');p.add_argument('--include-private',action='store_true');p.add_argument('--review',action='store_true')
    p=sub.add_parser('api-diff-report');p.add_argument('report_id')
    for name in ('mutation-plan','mutation-run'):
        p=sub.add_parser(name);p.add_argument('run_id');p.add_argument('question');p.add_argument('input');p.add_argument('--target',action='append',required=True);p.add_argument('--mutants',type=int,default=1)
        if name=='mutation-run':p.add_argument('--expected-plan',required=True)
    p=sub.add_parser('mutation-report');p.add_argument('report_id')
    for name in ('task-submit','job-status','job-list','job-cancel','job-retry'):
        p=sub.add_parser(name);p.add_argument('--port',type=int,default=8790)
        if name in {'job-status','job-cancel','job-retry'}:p.add_argument('job_id')
        if name in {'task-submit','job-retry'}:p.add_argument('input')
        if name=='task-submit':p.add_argument('--wait',action='store_true')
        if name=='job-list':p.add_argument('--status');p.add_argument('--limit',type=int,default=100)
    for name in ['files','read','write','check','run','ask','agent','wheel-plan','wheel-install']:
        p=sub.add_parser(name);p.add_argument('run_id')
        if name in {'read','write','wheel-plan','wheel-install'}: p.add_argument('path')
        if name=='write': p.add_argument('--file',required=True,help='Actual UTF-8 input file')
        if name in {'check','run'}: p.add_argument('argv',nargs=argparse.REMAINDER)
        if name in {'ask','agent'}: p.add_argument('question')
        if name=='ask':p.add_argument('--path',action='append',default=[])
        if name=='agent': p.add_argument('--steps',type=int,default=4)
        if name.startswith('wheel-'): p.add_argument('--allowlist',required=True)
    for name in ASSURANCE_COMMANDS:sub.choices[name].add_argument('--port',type=int,help='Use the live authenticated local service instead of opening state directly')
    args=parser.parse_args();explicit_data=args.data is not None
    if args.data is None:args.data=str(ROOT/'data')
    app=None;exitcode=0
    try:
        if args.command in ASSURANCE_COMMANDS and args.port is not None:
            if explicit_data:raise Denied('CLI_STATE','Choose a live --port or direct --data, not both')
            result=live_assurance(args)
        elif args.command in {'task-submit','job-status','job-list','job-cancel','job-retry'}:
            from .client import Client
            from .common import bounded_json
            client=Client(args.port)
            if args.command=='task-submit':
                supplied=bounded_json(args.input,131072);operation=supplied.pop('operation');result=client.submit(operation,**supplied)
                if args.wait:result=client.wait(result['id'])
            elif args.command=='job-status':result=client.job(args.job_id)
            elif args.command=='job-list':result=dict(jobs=client.jobs(args.status,args.limit))
            elif args.command=='job-cancel':result=client.cancel(args.job_id)
            else:result=client.retry(args.job_id,bounded_json(args.input,131072))
        elif args.command=='configure':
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
            elif c=='findings':result=app.findings(args.run_id)
            elif c=='sarif':result=app.sarif(args.run_id)
            elif c=='scan-delta':result=app.scan_delta(args.run_id,args.checkpoint_id,args.review)
            elif c=='search':result=app.search(args.run_id,args.query,args.glob,not args.ignore_case,args.limit)
            elif c=='explain-finding':result=app.explain_finding(args.run_id,args.finding_id)
            elif c=='suite-compare':result=app.compare_suites(args.baseline,args.candidate,args.review)
            elif c in {'verification-plan','verification-run'}:
                from .common import bounded_json
                commands=bounded_json(args.input,65536)
                result=app.verification_plan(args.run_id,commands,args.repetitions) if c=='verification-plan' else app.verification_run(args.run_id,commands,args.repetitions,args.expected_plan)
            elif c=='verification-report':result=app.verification_report(args.verification_id)
            elif c=='policy':result=app.policy(args.run_id)
            elif c=='policy-set':
                from .common import bounded_json
                result=app.policy_set(args.run_id,bounded_json(args.input),args.expected_revision)
            elif c=='symbols':result=app.symbols(args.run_id)
            elif c=='symbol':result=app.symbol(args.run_id,args.symbol_id)
            elif c=='read-range':result=app.read_range(args.run_id,args.path,args.start,args.end,args.sha256)
            elif c=='context':result=app.select_context(args.run_id,args.question,args.path)
            elif c=='ask-focused':result=app.focused_question(args.run_id,args.question,args.path)
            elif c=='tests':result=app.discover_tests(args.run_id)
            elif c in {'test-plan','test-run'}:
                from .common import bounded_json
                supplied=bounded_json(args.input,65536)
                result=app.test_plan(args.run_id,supplied['changed_paths'],supplied.get('selectors')) if c=='test-plan' else app.test_run(args.run_id,supplied['changed_paths'],args.expected_plan,supplied.get('selectors'))
            elif c=='test-impact':result=app.test_impact(args.run_id,args.checkpoint_id)
            elif c=='test-report':result=app.test_report(args.report_id)
            elif c=='propose-change':result=app.propose_change(args.run_id,args.question,args.target,args.path,args.allow_deletions)
            elif c=='proposal':result=app.proposal(args.proposal_id)
            elif c=='proposals':result=dict(proposals=app.proposals(args.run))
            elif c=='proposal-apply':result=app.apply_proposal(args.run_id,args.proposal_id,args.expected_plan)
            elif c=='change-experiment':
                from .common import bounded_json
                result=app.change_experiment(args.run_id,args.proposal_id,args.expected_plan,bounded_json(args.input,65536))
            elif c=='experiment-report':result=app.experiment(args.report_id)
            elif c=='repair-proposal':result=app.repair_proposal(args.experiment_id,args.question,args.target)
            elif c=='source-track':result=app.track_source(args.run_id,args.checkpoint)
            elif c=='source-refresh-plan':result=app.source_refresh_plan(args.run_id)
            elif c=='source-refresh':result=app.refresh_source(args.run_id,args.expected_plan)
            elif c=='source-refresh-report':result=app.source_refresh_report(args.report_id)
            elif c=='suite-artifacts':result=app.suite_artifacts(args.suite_id)
            elif c=='artifact-capture':
                from .common import bounded_json
                result=app.capture_artifacts(args.suite_id,bounded_json(args.input,65536),args.expected_inventory)
            elif c=='artifact-report':result=app.artifact_report(args.capture_id)
            elif c=='artifact-export':
                from .common import safe_path,digest
                target=Path(args.output);safe_path(target.parent,target.name,write=True);raw=app.artifact_bytes(args.capture_id,args.path)
                with target.open('xb') as stream:stream.write(raw)
                result=dict(output=str(target.resolve()),bytes=len(raw),sha256=digest(target))
            elif c=='artifact-ask':result=app.explain_artifacts(args.capture_id,args.question,args.path)
            elif c=='workspace-contract':result=app.workspace_contract(args.run_id)
            elif c=='contract-check':result=app.check_workspace_contract(args.run_id)
            elif c=='contract-set':
                from .common import bounded_json
                result=app.set_workspace_contract(args.run_id,bounded_json(args.input,65536),args.expected_revision)
            elif c in {'acceptance-plan','acceptance-run'}:
                from .common import bounded_json
                supplied=bounded_json(args.input,32768)
                result=app.acceptance_plan(args.run_id,supplied) if c=='acceptance-plan' else app.acceptance_run(args.run_id,supplied,args.expected_plan)
            elif c=='acceptance-report':result=app.acceptance_report(args.report_id)
            elif c=='acceptance-compare':result=app.acceptance_compare(args.baseline,args.candidate,args.review)
            elif c=='recipe-create':
                from .common import bounded_json
                result=app.create_acceptance_recipe(args.run_id,args.title,bounded_json(args.input,32768))
            elif c=='recipe':result=app.acceptance_recipe(args.recipe_id)
            elif c=='recipes':result=dict(recipes=app.acceptance_recipes(args.run))
            elif c=='recipe-plan':result=app.recipe_plan(args.run_id,args.recipe_id)
            elif c=='recipe-run':result=app.run_recipe(args.run_id,args.recipe_id,args.expected_plan)
            elif c in {'agent-experiment-plan','agent-experiment'}:
                from .common import bounded_json
                supplied=bounded_json(args.input,32768)
                result=app.agent_experiment_plan(args.run_id,args.question,supplied,args.steps) if c=='agent-experiment-plan' else app.agent_experiment(args.run_id,args.question,supplied,args.expected_plan,args.steps)
            elif c=='agent-experiment-report':result=app.agent_experiment_report(args.report_id)
            elif c=='api-diff':result=app.api_diff(args.run_id,args.checkpoint_id,args.path,args.include_private,args.review)
            elif c=='api-diff-report':result=app.api_diff_report(args.report_id)
            elif c in {'mutation-plan','mutation-run'}:
                from .common import bounded_json
                supplied=bounded_json(args.input,32768)
                result=app.mutation_plan(args.run_id,args.question,args.target,supplied,args.mutants) if c=='mutation-plan' else app.mutation_run(args.run_id,args.question,args.target,supplied,args.expected_plan,args.mutants)
            elif c=='mutation-report':result=app.mutation_report(args.report_id)
            elif c=='files': result=app.files(args.run_id)
            elif c=='read': result=app.read(args.run_id,args.path)
            elif c=='write': result=app.write(args.run_id,args.path,Path(args.file).read_text(encoding='utf-8-sig'))
            elif c in {'check','run'}: result=app.command(args.run_id,args.argv[1:] if args.argv[:1]==['--'] else args.argv,execute=c=='run')
            elif c=='ask': result=app.question(args.run_id,args.question,args.path)
            elif c=='agent': result=app.agent(args.run_id,args.question,args.steps)
            else: result=app.wheel(args.run_id,args.path,args.allowlist,install=c=='wheel-install')
            if result.get('allowed') is False or result.get('passed') is False or result.get('consistent') is False: exitcode=2
        if isinstance(result,dict) and (result.get('allowed') is False or result.get('passed') is False or result.get('consistent') is False):exitcode=2
        if args.command in {'findings','sarif','scan-delta'}:
            records=result['runs'][0]['results'] if args.command=='sarif' else result['new'] if args.command=='scan-delta' else result['findings']
            threshold=getattr(args,'fail_on',None);levels={'LOW':1,'MEDIUM':2,'HIGH':3,'CRITICAL':4}
            if threshold and any(levels[(r['properties']['severity'] if args.command=='sarif' else r['severity'])]>=levels[threshold] for r in records):exitcode=2
            if args.output:
                from .common import safe_path
                target=Path(args.output);safe_path(target.parent,target.name,write=True)
                with target.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,ensure_ascii=True)
                result=dict(output=str(target.resolve()),records=len(records))
        print(json.dumps(result,indent=2,ensure_ascii=True))
    except (Denied,ValueError,OSError,KeyError,TypeError,RuntimeError) as e:
        print(json.dumps(dict(error=redact(str(e)),code=getattr(e,'code','ERROR'))));exitcode=2
    finally:
        if app: app.close()
    raise SystemExit(exitcode)

if __name__=='__main__': main()
