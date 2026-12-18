import sys, unittest
sys.path.insert(0,'..')
from app import Board, MCP_INSTRUCTIONS
class Linked(unittest.TestCase):
 def setUp(self):
  self.b=Board(); self.pid=self.b.create_project('alpha','Alpha','Ziel','markus')
  for a,r in (('nova','agent'),('grok','agent'),('lead','lead')):
   self.b.grant(a,self.pid,r); self.b.ack(a,self.pid)
  self.b.ack('markus',self.pid)
 def test_chain_discoverable_from_entry(self):
  eid=self.b.create_entry('nova',self.pid,'todo','Merge task','origin order')
  fid=self.b.followup_store('nova',self.pid,'grok','do merge task','linked order',title='Prompt',entry_ref=eid)
  self.b.followup_approve('lead',fid)
  a=self.b.request_approval('grok',self.pid,'merge','Merge PR','needed',scope='repo PR 1',head_sha='a'*40,entry_ref=eid)
  self.b.chat_post('grok',self.pid,'approval requested',[eid])
  e=self.b.get_entry('nova',eid)
  self.assertEqual([a['id']],[x['id'] for x in e['linked_approvals']])
  self.assertEqual([fid],[x['id'] for x in e['linked_followups']])
  self.assertTrue(e['approval_required']); self.assertEqual('in_queue',e['status'])
  self.assertEqual([a['id']],e['provenance']['approval_ids'])
  self.assertEqual(eid,a['entry']['id']); self.assertEqual('Merge task',a['entry']['title'])
  f=self.b.followup_get('nova',fid); self.assertEqual(eid,f['entry']['id'])
  listed=self.b.list_entries('nova',self.pid,sheet='todo')[0]
  self.assertTrue(listed['approval_required']); self.assertEqual(a['id'],listed['linked_approvals'][0]['id'])
  brief=self.b.brief('grok',self.pid)
  self.assertEqual(eid,brief['pending_approvals'][0]['entry_ref'])
  self.assertEqual(eid,brief['followups_for_me'][0]['entry_ref'])
  # status-filtered followup list regression (was entries.status 500)
  self.assertEqual([fid],[x['id'] for x in self.b.followup_list('nova',self.pid,status='freigegeben')])
 def test_instructions_require_links(self):
  for phrase in ('Provenance chain','board_get_entry','linked_approvals','entry_ref','draft follow-up alone','order -> decision -> execution -> evidence'):
   self.assertIn(phrase,MCP_INSTRUCTIONS)
if __name__=='__main__': unittest.main()
