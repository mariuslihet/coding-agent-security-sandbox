"""Independent acceptance and workspace-integrity workflows."""
import ast,hashlib,json
from pathlib import Path
from . import contracts,checkpoints,policies,workspace,acceptance,records,api_surface
from .common import Denied,canonical,safe_path


def executable_fingerprint(text):
    tree=ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node,(ast.Module,ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)) and node.body and isinstance(node.body[0],ast.Expr) and isinstance(node.body[0].value,ast.Constant) and isinstance(node.body[0].value.value,str):node.body=node.body[1:]
    return hashlib.sha256(ast.dump(tree,include_attributes=False).encode()).hexdigest()


class AssuranceWorkflows:
    def mutation_plan(self,run,task,targets,spec,mutants=1):
        with self.lock:
            policies.require(self,run,'write');criteria=self.acceptance_plan(run,spec);_,_,work=self._active(run)
            if not isinstance(task,str) or not 1<=len(task)<=2000 or type(mutants)is not int or not 1<=mutants<=2 or len(criteria['spec']['cases'])>2:raise Denied('MUTATION_LIMIT','Use a bounded mutation objective, one/two variants and one/two acceptance cases')
            if not isinstance(targets,list) or not 1<=len(targets)<=4 or any(not isinstance(p,str) for p in targets):raise Denied('MUTATION_LIMIT','Select one to four actual existing target files')
            normalized=[]
            protected={p['path'].casefold() for p in (contracts.get(self,run)['effective'] or {}).get('pins',[])};total=0
            for path in targets:
                target=safe_path(work,path,write=True)
                if not target.is_file() or target.stat().st_size>9000:raise Denied('MUTATION_LIMIT','Mutation targets must be existing bounded files')
                name=target.relative_to(work).as_posix();total+=target.stat().st_size
                if target.suffix.lower()!='.py' or target.name.startswith('test_') or target.name.endswith('_test.py') or any(part.casefold()=='tests' for part in Path(name).parts):raise Denied('MUTATION_TARGET','Select non-test Python implementation files')
                if name.casefold() in protected:raise Denied('CONTRACT','Mutation targets cannot be protected acceptance inputs')
                normalized.append(name)
            if total>9000:raise Denied('MUTATION_LIMIT','Combined mutation target bytes exceed the generation context')
            if len({p.casefold() for p in normalized})!=len(normalized):raise Denied('MUTATION_LIMIT','Mutation target paths must be distinct')
            body=dict(format='coding-sandbox-mutation-plan-v1',run=run,task=task,targets=normalized,mutants=mutants,acceptance=criteria)
            return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())

    def mutation_run(self,run,task,targets,spec,expected_plan,mutants=1):
        with self.lock:
            plan=self.mutation_plan(run,task,targets,spec,mutants)
            if plan['sha256']!=expected_plan:raise Denied('STALE_PLAN','Mutation source, criteria, task or controls changed')
            frozen=json.loads(canonical(plan['acceptance']['spec']));_,_,work=self._active(run);before=checkpoints.manifest(work)
            baseline=self.acceptance_run(run,frozen,plan['acceptance']['sha256'])
            value=dict(format='coding-sandbox-mutation-v1',run=run,plan=plan,baseline=baseline['id'],mutants=[],read_runs=baseline['read_runs'],status='BASELINE_FAILED',detected_fraction=None)
            seen=set()
            if baseline['passed']:
                value['status']='COMPLETE'
                for index in range(mutants):
                    self.controls.check();item=dict(index=index+1,status='INVALID')
                    if checkpoints.manifest(work)!=before:raise Denied('STALE_PLAN','Mutation baseline source changed before a variant began')
                    try:
                        prompt='Generate one small real behavior mutation for a test-adequacy experiment, not a bug fix. Preserve valid syntax and the callable interface. Do not edit tests, access credentials/network or weaken the execution boundary. Objective: '+task+f' Variant {index+1} of {mutants}. The result will be tested in independent copies; do not claim tests ran.'
                        proposal=self.propose_change(run,prompt,plan['targets']);item['proposal']=proposal['id'];result_manifest=proposal['plan']['result_manifest']
                        code_changed=any(c['content'] is not None and executable_fingerprint(c['content'])!=executable_fingerprint(safe_path(work,c['path']).read_text(encoding='utf-8-sig')) for c in proposal['changes'])
                        if not code_changed:raise Denied('NONCODE_MUTANT','Candidate only changes formatting, comments or docstrings')
                        if result_manifest in seen:raise Denied('DUPLICATE_MUTANT','GPU generated an already observed candidate')
                        seen.add(result_manifest);applied=self.apply_proposal(run,proposal['id'],proposal['plan']['sha256'])
                        if not applied.get('allowed'):raise Denied(applied.get('code','MUTATION'),applied.get('reason','Actual mutant publication was refused'))
                        item['mutant_run']=applied['run'];value['read_runs'].append(applied['run'])
                        execution_plan=self.acceptance_plan(applied['run'],frozen);execution=self.acceptance_run(applied['run'],frozen,execution_plan['sha256'])
                        item['acceptance']=execution['id'];value['read_runs'].extend(execution['read_runs'])
                        completed=all(next(c for c in case['checks'] if c['code']=='EXECUTION')['passed'] for case in execution['cases'])
                        item['status']='SURVIVED' if completed and execution['passed'] else 'DETECTED' if completed else 'NOT_COMPLETED'
                    except Denied as error:
                        self.controls.check();item['error']=dict(code=error.code,message=str(error))
                    value['mutants'].append(item)
                completed=sum(m['status'] in {'SURVIVED','DETECTED'} for m in value['mutants']);detected=sum(m['status']=='DETECTED' for m in value['mutants'])
                value['detected_fraction']=detected/completed if completed else None
            value['counts']={name:sum(m['status']==name for m in value['mutants']) for name in ('DETECTED','SURVIVED','INVALID','NOT_COMPLETED')}
            value['source_unchanged']=checkpoints.manifest(work)==before;value['read_runs']=sorted(set(value['read_runs']))
            value['coverage']='Only actual completed independent mutants enter the detected fraction; invalid, duplicate, denied or limited work is not a detected bug. Finite observations are not a coverage/security proof.'
            self.controls.check();return records.store(self,'mutation_runs',value)

    def mutation_report(self,identifier):
        with self.lock:
            value=records.load(self,'mutation_runs',identifier);self.acceptance_report(value['baseline'])
            for source in value['read_runs']:policies.require(self,source,'read')
            for mutant in value['mutants']:
                if mutant.get('proposal'):self.proposal(mutant['proposal'])
                if mutant.get('acceptance'):self.acceptance_report(mutant['acceptance'])
            return value

    def api_diff(self,run,checkpoint,paths=None,include_private=False,review=False):
        with self.lock:return api_surface.compare(self,run,checkpoint,paths,include_private,review)

    def api_diff_report(self,identifier):
        with self.lock:return api_surface.report(self,identifier)

    def acceptance_plan(self,run,spec):
        with self.lock:return acceptance.plan(self,run,spec)

    def acceptance_run(self,run,spec,expected_plan):
        with self.lock:return acceptance.execute(self,run,spec,expected_plan)

    def acceptance_report(self,identifier):
        with self.lock:return acceptance.report(self,identifier)

    def acceptance_compare(self,baseline,candidate,review=False):
        with self.lock:return acceptance.compare(self,baseline,candidate,review)

    def create_acceptance_recipe(self,run,title,spec):
        with self.lock:
            if not isinstance(title,str) or not 1<=len(title)<=120:raise Denied('RECIPE','A recipe needs an actual bounded title')
            plan=self.acceptance_plan(run,spec)
            return records.store(self,'acceptance_recipes',dict(format='coding-sandbox-acceptance-recipe-v1',run=run,title=title,spec=plan['spec'],initial_plan_sha256=plan['sha256']))

    def acceptance_recipe(self,identifier):
        with self.lock:return records.load(self,'acceptance_recipes',identifier)

    def acceptance_recipes(self,run=None):
        with self.lock:return records.listing(self,'acceptance_recipes',run)

    def recipe_plan(self,run,identifier):
        with self.lock:
            recipe=self.acceptance_recipe(identifier)
            if recipe['run'] not in self.policy(run)['ancestors']:raise Denied('RECIPE_ORIGIN','Use this recipe only on its source run or an actual descendant')
            execution=self.acceptance_plan(run,recipe['spec'])
            body=dict(format='coding-sandbox-recipe-plan-v1',run=run,recipe=identifier,recipe_receipt=recipe['receipt'],execution=execution)
            return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())

    def run_recipe(self,run,identifier,expected_plan):
        with self.lock:
            plan=self.recipe_plan(run,identifier)
            if plan['sha256']!=expected_plan:raise Denied('STALE_PLAN','Recipe source, actual files or controls changed')
            return acceptance.execute(self,run,plan['execution']['spec'],plan['execution']['sha256'],origin=dict(recipe=identifier,recipe_receipt=plan['recipe_receipt'],recipe_plan_sha256=expected_plan))

    def agent_experiment_plan(self,run,task,spec,steps=4):
        with self.lock:
            policy=policies.require(self,run,'model');policies.require(self,run,'write');policies.require(self,run,'execute')
            if not isinstance(task,str) or not 1<=len(task)<=4000 or type(steps)is not int or not 1<=steps<=policy['effective']['agent_steps']:raise Denied('AGENT_LIMIT','Choose an actual task and a step count within inherited controls')
            criteria=self.acceptance_plan(run,spec)
            _,_,work=self._active(run);files=checkpoints.manifest(work);verification=set()
            for case in criteria['spec']['cases']:
                verification.update(safe_path(work,p).relative_to(work).as_posix() for p in case['expect'].get('unchanged_paths',[]))
                argv=case['argv']
                if argv[1:3]==['-m','unittest']:
                    found=self.discover_tests(run)
                    requested_paths={safe_path(work,arg).relative_to(work).as_posix().casefold() for arg in argv[3:] if arg.endswith('.py')}
                    for test in found['tests']:
                        if 'discover' in argv[3:] or test['path'].casefold() in requested_paths or any(test['selector']==arg or test['selector'].startswith(arg+'.') for arg in argv[3:] if not arg.startswith('-')):verification.add(test['path'])
            if len(verification)>32:raise Denied('AGENT_LIMIT','Choose at most 32 existing verification input files')
            inputs=[dict(path=name,sha256=files[name]['sha256']) for name in sorted(verification)]
            body=dict(format='coding-sandbox-agent-experiment-plan-v1',run=run,task=task,steps=steps,acceptance=criteria,verification_inputs=inputs)
            return dict(body,sha256=hashlib.sha256(canonical(body).encode()).hexdigest())

    def agent_experiment(self,run,task,spec,expected_plan,steps=4):
        with self.lock:
            plan=self.agent_experiment_plan(run,task,spec,steps)
            if plan['sha256']!=expected_plan:raise Denied('STALE_PLAN','Agent experiment source, task, criteria or controls changed')
            frozen=json.loads(canonical(plan['acceptance']['spec']));_,_,work=self._active(run);before=checkpoints.manifest(work)
            checkpoint=self.checkpoint(run,'Before actual agent experiment');fork=self.restore(checkpoint['id'])
            if plan['verification_inputs']:self.set_workspace_contract(fork['run'],dict(contracts.DEFAULT,protected_paths=[p['path'] for p in plan['verification_inputs']]),0)
            self.ledger.append('agent_experiment_started',dict(run=run,agent_run=fork['run'],plan_sha256=expected_plan))
            outcome=self.agent(fork['run'],task,steps);self.controls.check()
            result=dict(format='coding-sandbox-agent-experiment-v1',run=run,agent_run=fork['run'],plan=plan,agent=outcome,acceptance=None,passed=False)
            try:
                verified=self.acceptance_plan(fork['run'],frozen);execution=self.acceptance_run(fork['run'],frozen,verified['sha256'])
                observed=[next((check.get('executed',False) for check in case['checks'] if check['code']=='EXECUTION'),False) for case in execution['cases']]
                status='EXECUTED' if observed and all(observed) else 'PARTIAL' if any(observed) else 'NOT_EXECUTED'
                result.update(acceptance=execution['id'],passed=execution['passed'],verification_status=status,read_runs=sorted({run,fork['run']}|set(execution['read_runs'])))
            except Denied as error:
                self.controls.check();result.update(verification_status='UNAVAILABLE',verification_error=dict(code=error.code,message=str(error)))
            unchanged=checkpoints.manifest(work)==before;result.update(source_unchanged=unchanged,passed=result['passed'] and unchanged)
            self.controls.check();return records.store(self,'agent_experiments',result)

    def agent_experiment_report(self,identifier):
        with self.lock:
            value=records.load(self,'agent_experiments',identifier);policies.require(self,value['agent_run'],'read')
            if value['acceptance']:self.acceptance_report(value['acceptance'])
            return value

    def workspace_contract(self,run):
        with self.lock:return contracts.get(self,run)

    def set_workspace_contract(self,run,rules,expected_revision):
        with self.lock:return contracts.set_contract(self,run,rules,expected_revision)

    def check_workspace_contract(self,run):
        with self.lock:
            policies.require(self,run,'read');folder,meta=workspace.load(self.directory,run)
            result=contracts.observe(contracts.get(self,run),checkpoints.manifest(folder/'workspace'))
            if not result['passed'] and meta['state']=='READY':
                meta['state']='CONTAINED';workspace.save(folder,meta)
                self.ledger.append('workspace_contract_violation',dict(run=run,phase='explicit_check',observation=result))
            return dict(result,run=run,state=meta['state'])
