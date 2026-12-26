"""Fixed inert supplied-data tests; no platform, clock, IPC or process access."""
from dataclasses import FrozenInstanceError, replace
import unittest

from purposeguard import lab_startup_admission as m


def ident(n):
    return bytes([n])*16


B=m.Binding(ident(1),ident(2),ident(3),ident(4),ident(5),
            m.Endpoint(ident(6),m.R,m.G),m.Endpoint(ident(7),m.G,m.R),100,1000)

FALSE_FLAGS=("source_authenticated","provenance_verified","startup_authorized","launch_authorized",
             "stop_authorized","closure_verified","teardown_verified","isolation_verified",
             "shutdown_confirmed","qualification_ready","native_called","controller_invoked",
             "vm_touched","activation_pin_present","driver_complete")


def fixture(binding=B,ticks=None):
    if ticks is None:ticks=tuple(binding.origin+i for i in range(7))
    start,t1,a1,t2,a2,t3,a3=ticks
    first=m.Message(binding,1,"ready",m.G,m.R,binding.guardian_to_recorder.label,
                    binding.nonce,t1,(0,start))
    second=m.Message(binding,2,"ready",m.R,m.G,binding.recorder_to_guardian.label,
                     binding.nonce,t2,(1,a1))
    arm=m.Message(binding,3,"arm",m.R,m.G,binding.recorder_to_guardian.label,
                  binding.nonce,t3,(2,a2))
    return (m.Observation(binding,1,m.R,"startup_positive",start),
            m.Observation(binding,2,m.G,"asserted",t1,first),
            m.Observation(binding,3,m.R,"accepted",a1,first),
            m.Observation(binding,4,m.R,"asserted",t2,second),
            m.Observation(binding,5,m.G,"accepted",a2,second),
            m.Observation(binding,6,m.R,"asserted",t3,arm),
            m.Observation(binding,7,m.G,"accepted",a3,arm))


class StartupAdmissionTests(unittest.TestCase):
    def flags(self, result):
        self.assertIs(result["synthetic_only"], True)
        for field in FALSE_FLAGS:self.assertIs(result[field],False,field)

    def run_fixture(self,b=B,events=None):
        gate=m.StartupAdmission(b)
        for event in fixture(b) if events is None else events:
            self.flags(gate.observe(event))
        return gate

    def reject(self,index,mutation,events=None):
        events=fixture() if events is None else events
        gate=m.StartupAdmission(B)
        for e in events[:index]:gate.observe(e)
        result=gate.observe(mutation(events[index]))
        self.flags(result)
        self.assertEqual(result["result"],"not_ready")
        self.assertIsNone(result["synthetic_arm"])
        self.assertNotEqual(result["reason"],"incomplete_evidence")
        self.assertEqual(result,gate.observe(events[index]))
        self.assertEqual(result,gate.finish())
        return result

    def test_exact_one_use_sequence_and_immutable_synthetic_arm(self):
        events=fixture()
        gate=m.StartupAdmission(B)
        self.flags(gate.snapshot())
        for i,e in enumerate(events[:-1]):
            result=gate.observe(e)
            self.flags(result)
            self.assertEqual(result["observations_consumed"],i+1)
            self.assertEqual(result["result"],"not_ready")
            self.assertIsNone(result["synthetic_arm"])
        pending=gate.snapshot()
        self.assertEqual((pending["sender_assertions"],pending["receiver_acceptances"],pending["ready_receipts"]),
                         (3,2,2))
        self.assertEqual(pending["pending_sequence"],3)
        self.assertEqual(pending["proposed_arm_tick"],events[5].tick)
        accepted=gate.observe(events[-1])
        self.assertEqual(accepted["result"],"synthetic_arm_consistent")
        self.assertEqual((accepted["sender_assertions"],accepted["receiver_acceptances"],accepted["ready_receipts"]),
                         (3,3,2))
        self.assertEqual(accepted["synthetic_arm"].arm_tick,events[5].tick)
        self.assertEqual(accepted["synthetic_arm"].deadline,events[5].tick+10*B.frequency)
        self.assertEqual(accepted["synthetic_arm"].outer_deadline,B.origin+15*B.frequency)
        self.assertIsNone(accepted["pending_sequence"])
        self.flags(accepted)
        with self.assertRaises(FrozenInstanceError):accepted["synthetic_arm"].arm_tick=0
        self.assertEqual(gate.finish(),accepted)
        self.assertEqual(self.run_fixture().finish(),accepted) # same fixture, not a fresh observation
        later=gate.observe(events[-1])
        self.assertEqual(later["reason"],"trailing_evidence")
        self.assertIsNone(later["synthetic_arm"])
        self.assertEqual(later["proposed_arm_tick"],events[5].tick)
        self.assertEqual(later,gate.observe(events[0]))

    def test_distinct_direction_bound_endpoints_and_identity(self):
        for b in (replace(B,guardian_to_recorder=B.recorder_to_guardian),
                  replace(B,guardian_to_recorder=replace(B.guardian_to_recorder,label=ident(6))),
                  replace(B,recorder_to_guardian=replace(B.recorder_to_guardian,sender=m.G)),
                  replace(B,guardian_to_recorder=replace(B.guardian_to_recorder,receiver=m.G)),
                  replace(B,guardian=B.trial),replace(B,nonce=B.clock_domain),replace(B,trial=b"\0"*16),
                  replace(B,review=b"short"),replace(B,recorder_to_guardian=ident(6))):
            gate=m.StartupAdmission(b)
            r=gate.snapshot()
            self.flags(r)
            self.assertEqual(r["result"],"not_ready")
            self.assertNotEqual(r["reason"],"incomplete_evidence")
            self.assertEqual(r,gate.observe(fixture()[0]))
        clone=replace(B,recorder_to_guardian=replace(B.recorder_to_guardian),
                      guardian_to_recorder=replace(B.guardian_to_recorder))
        self.assertEqual(self.run_fixture(B,fixture(clone)).finish()["result"],"synthetic_arm_consistent")

    def test_exclusive_prearm_deadline_and_no_lifetime_extension(self):
        boundary=B.origin+5*B.frequency
        for final in (boundary-1,boundary,boundary+1):
            t=(B.origin,B.origin+1,B.origin+2,B.origin+3,B.origin+4,boundary-1,final)
            result=self.run_fixture(B,fixture(B,t)).finish()
            if final==boundary-1:
                self.assertEqual(result["result"],"synthetic_arm_consistent")
                self.assertEqual(result["synthetic_arm"].arm_tick,boundary-1)
                self.assertLess(result["synthetic_arm"].deadline,result["synthetic_arm"].outer_deadline)
            else:
                self.assertEqual(result["reason"],"invalid_clock")
                self.assertIsNone(result["synthetic_arm"])
                self.assertEqual(result["proposed_arm_tick"],boundary-1)
                self.assertTrue(result["raw_uncertainty"])
            self.flags(result)
        for index in range(7):
            r=self.reject(index,lambda e:replace(e,tick=boundary))
            self.assertEqual(r["reason"],"invalid_clock")

    def test_exact_tick_domain_frequency_and_origin_bounds(self):
        for b in (replace(B,origin=-1),replace(B,origin=True),replace(B,origin=1000.0),
                  replace(B,frequency=0),replace(B,frequency=True),replace(B,frequency=100.0),
                  replace(B,frequency=1<<63),replace(B,origin=(1<<63)-1),
                  replace(B,clock_domain=b""),replace(B,frequency=-1)):
            r=m.StartupAdmission(b).snapshot()
            self.assertEqual(r["result"],"not_ready")
            self.assertNotEqual(r["reason"],"incomplete_evidence")
            self.flags(r)
        bounded=replace(B,frequency=1,origin=(1<<63)-1-15)
        result=self.run_fixture(bounded,fixture(bounded,(bounded.origin,)*7)).finish()
        self.assertEqual(result["result"],"synthetic_arm_consistent")
        self.assertEqual(result["synthetic_arm"].outer_deadline,(1<<63)-1)
        altered=replace(bounded,origin=bounded.origin+1)
        self.assertEqual(m.StartupAdmission(altered).snapshot()["reason"],"invalid_clock")

    def test_clock_rollback_future_sender_and_binding_mutations(self):
        events=fixture()
        self.assertEqual(self.reject(0,lambda e:replace(e,tick=B.origin-1))["reason"],"invalid_clock")
        for i in range(1,7):
            self.assertEqual(self.reject(i,lambda e,i=i:replace(e,tick=events[i-1].tick-1))["reason"],
                             "invalid_clock")
        for b in (replace(B,clock_domain=ident(8)),replace(B,frequency=B.frequency+1),
                  replace(B,origin=B.origin+1),replace(B,trial=ident(8)),
                  replace(B,review=ident(8)),replace(B,guardian=ident(8)),replace(B,nonce=ident(8))):
            self.reject(0,lambda e,b=b:replace(e,binding=b))
            self.reject(2,lambda e,b=b:replace(e,message=replace(e.message,binding=b)))
        for i in (1,3,5):
            self.reject(i,lambda e:replace(e,message=replace(e.message,sent_tick=e.tick+1)))
        # Discrete equal ticks are permitted, but do not replace consumed receipts.
        result=self.run_fixture(B,fixture(B,(B.origin,)*7)).finish()
        self.assertEqual(result["result"],"synthetic_arm_consistent")
        self.assertEqual(result["synthetic_arm"].arm_tick,B.origin)

    def test_exact_roles_ordinals_sequence_and_closed_types(self):
        class Role(str):pass
        class Number(int):pass
        for i in range(7):
            for value in (True,float(i+1),Number(i+1),i+2):
                self.reject(i,lambda e,value=value:replace(e,ordinal=value))
            for value in (Role(m.R),m.G if fixture()[i].role==m.R else m.R):
                self.reject(i,lambda e,value=value:replace(e,role=value))
            for value in (True,float(fixture()[i].tick),Number(fixture()[i].tick)):
                self.reject(i,lambda e,value=value:replace(e,tick=value))
        for i in (1,2,3,4,5,6):
            for value in (True,4,float(fixture()[i].message.sequence),Number(fixture()[i].message.sequence)):
                self.reject(i,lambda e,value=value:replace(e,message=replace(e.message,sequence=value)))
            self.reject(i,lambda e:replace(e,message=replace(e.message,sender=Role(e.message.sender))))
            self.reject(i,lambda e:replace(e,message=replace(e.message,kind="other")))

    def test_wrong_message_direction_endpoints_nonce_receipts(self):
        for i in (1,2,3,4,5,6):
            for field,value in (("sender",m.R if fixture()[i].message.sender==m.G else m.G),
                                ("receiver",m.R if fixture()[i].message.receiver==m.G else m.G),
                                ("endpoint",ident(8)),("nonce",ident(8)),
                                ("previous_receipt",(0,0)),("previous_receipt",(True,1000)),
                                ("previous_receipt",None)):
                self.reject(i,lambda e,field=field,value=value:replace(e,message=replace(e.message,**{field:value})))
        for index in (3,5):
            self.reject(index,lambda e:replace(e,message=replace(e.message,
                        previous_receipt=(e.message.previous_receipt[0],e.message.previous_receipt[1]+1))))

    def test_missing_evidence_is_sticky_only_on_finish(self):
        events=fixture()
        for size in range(7):
            gate=self.run_fixture(B,events[:size])
            before=gate.snapshot()
            self.assertIsNone(before["synthetic_arm"])
            self.assertEqual(before["reason"],"incomplete_evidence")
            result=gate.finish()
            self.assertEqual(result["result"],"not_ready")
            self.assertEqual(result["reason"],"incomplete_evidence")
            if size in (2,4,6):
                self.assertTrue(result["raw_uncertainty"])
                self.assertTrue(result["unresolved_peer_receipt_possible"])
            for event in events[size:]:self.assertEqual(gate.observe(event),result)
            self.flags(result)
        gate=self.run_fixture(B,events[:4])
        self.assertEqual(gate.snapshot()["result"],"not_ready")
        for event in events[4:]:gate.observe(event)
        self.assertEqual(gate.finish()["result"],"synthetic_arm_consistent")

    def test_reordered_duplicate_replayed_or_unconsumed_receipt_fails(self):
        events=fixture()
        for index in range(6):
            self.reject(index,lambda e,index=index:events[index+1])
        for index in range(1,7):
            self.reject(index,lambda e,index=index:events[index-1])
        # Syntactically renumbering a stale receipt does not make it new.
        self.reject(4,lambda e:replace(events[2],ordinal=5,tick=e.tick))
        self.reject(5,lambda e:replace(e,message=replace(e.message,sequence=2,kind="ready")))
        self.reject(3,lambda e:replace(e,message=replace(e.message,previous_receipt=(1,events[1].tick))))
        self.reject(1,lambda e:replace(e,kind="accepted",role=m.R))
        self.reject(0,lambda e:replace(events[1],ordinal=1,tick=e.tick)) # no startup witness

    def test_sender_assertion_and_unverified_delivery_are_not_receiver_acceptance(self):
        events=fixture()
        for size in (2,4,6):
            gate=self.run_fixture(B,events[:size])
            prior=gate.snapshot()
            asserted=events[size-1].message
            self.assertEqual(prior["sender_assertions"],asserted.sequence)
            self.assertEqual(prior["receiver_acceptances"],asserted.sequence-1)
            ambiguous=m.Observation(B,size+1,asserted.sender,"delivery_unverified",events[size].tick,asserted)
            result=gate.observe(ambiguous)
            self.assertEqual(result["reason"],"delivery_unverified")
            self.assertEqual(result["pending_sequence"],asserted.sequence)
            self.assertEqual(result["receiver_acceptances"],prior["receiver_acceptances"])
            self.assertTrue(result["raw_uncertainty"])
            self.assertTrue(result["unresolved_peer_receipt_possible"])
            self.assertIsNone(result["synthetic_arm"])
            self.assertEqual(result["proposed_arm_tick"],prior["proposed_arm_tick"])
            self.assertEqual(gate.observe(events[size]),result)
            self.flags(result)
            self.reject(size,lambda e:replace(e,kind="delivery_unverified")) # wrong reporter
            self.reject(size,lambda e:replace(e,role=asserted.sender,kind="delivery_unverified",
                        message=replace(asserted,nonce=ident(9))))

    def test_unverified_startup_actor_or_malformed_payload_never_authorizes(self):
        events=fixture()
        gate=m.StartupAdmission(B)
        r=gate.observe(replace(events[0],kind="startup_unverified"))
        self.assertEqual(r["reason"],"startup_unverified")
        self.assertTrue(r["raw_uncertainty"])
        self.assertEqual(r,gate.observe(events[0]))
        for size in range(7):
            gate=self.run_fixture(B,events[:size])
            r=gate.observe(m.Observation(B,size+1,m.G,"actor_unverified",events[size].tick))
            self.assertEqual(r["reason"],"actor_unverified")
            self.assertTrue(r["raw_uncertainty"])
            self.assertIsNone(r["synthetic_arm"])
            self.assertEqual(r,gate.observe(events[size]))
            self.flags(r)
        for value in (None,False,1,{}):
            gate=m.StartupAdmission(value)
            self.flags(gate.finish())
            gate=m.StartupAdmission(B)
            self.flags(gate.observe(value))
        self.reject(0,lambda e:replace(e,message=events[1].message))
        self.reject(1,lambda e:replace(e,message=None))

    def test_returned_arm_result_is_detached_from_canonical_review_state(self):
        gate=self.run_fixture()
        first=gate.finish()
        expected=gate.snapshot()
        original=first["synthetic_arm"]
        self.assertIsNot(original,expected["synthetic_arm"])
        object.__setattr__(original,"arm_tick",0)
        object.__setattr__(original,"deadline",original.outer_deadline+1)
        object.__setattr__(original,"binding_key",())
        first["result"]="not_ready"
        first["qualification_ready"]=True
        for result in (gate.snapshot(),gate.finish()):
            self.assertEqual(result,expected)
            self.assertIsNot(result["synthetic_arm"],original)
            self.flags(result)
        after=gate.observe(fixture()[-1])
        self.assertEqual(after["reason"],"trailing_evidence")
        self.assertIsNone(after["synthetic_arm"])
        self.flags(after)
