"""Core inspection and release operations, independent of dashboard assets."""
from . import dependency_audit,python_analysis,releases
from .common import Denied

class InspectionWorkflows:
    def import_graph(self,run,entry=None):
        with self.lock:
            result=python_analysis.import_graph(self,run,entry)
            result['receipt']=self.ledger.append('import_graph',dict(run=run,manifest=result['manifest'],entry=entry,nodes=len(result['nodes']),edges=len(result['edges']),errors=len(result['errors'])))
            return result

    def related_question(self,run,entry,question):
        with self.lock:
            graph=self.import_graph(run,entry)
            if graph['errors']:raise Denied('GRAPH_INCOMPLETE','Import parsing has unresolved coverage errors; inspect the graph before asking for related-file context')
            if len(graph['reachable'])>6:raise Denied('CONTEXT_LIMIT','Local import closure exceeds the six-file GPU context bound')
            result=self.question(run,question,paths=graph['reachable']);result['import_graph_receipt']=graph['receipt'];return result

    def dependency_inventory(self,run):
        with self.lock:
            result=dependency_audit.inventory(self,run)
            result['receipt']=self.ledger.append('dependency_audit',dict(run=run,manifest=result['manifest'],consistent=result['consistent'],installed_files=result['installed_files'],issues=result['issues']))
            return result

    def release_plan(self,run,checkpoint,suite):
        with self.lock:
            try:
                result=releases.plan(self,run,checkpoint,suite)
                self.ledger.append('release_planned',dict(run=run,checkpoint=checkpoint,suite=suite,plan_sha256=result['sha256']))
                return result
            except Denied as e:return self._deny(run,e,dict(operation='release_plan'))

    def release_create(self,run,checkpoint,suite,expected_plan):
        with self.lock:
            try:return releases.create(self,run,checkpoint,suite,expected_plan)
            except Denied as e:return self._deny(run,e,dict(operation='release_create'))

    def release_check(self,release,archive=None):
        with self.lock:return releases.check(self,release,archive)

    def release_export(self,release,destination):
        with self.lock:return releases.export(self,release,destination)

    def release_bytes(self,release):
        with self.lock:
            releases.check(self,release)
            return (self.directory/'releases'/(release+'.zip')).read_bytes()
