"""Fixed pure synthetic data fixtures; no clock, IPC, process or OS operation."""
from dataclasses import replace
import unittest

from purposeguard import lab_startup_admission as e1
from purposeguard import lab_supervision_settlement as m


def ident(n):
    return bytes([n])*16


B=e1.Binding(ident(1),ident(2),ident(3),ident(4),ident(5),
             e1.Endpoint(ident(6),e1.R,e1.G),e1.Endpoint(ident(7),e1.G,e1.R),100,1000)
NID=ident(8)
FALSE_FLAGS=("source_authenticated","provenance_verified","startup_authorized","launch_authorized",
             "stop_authorized","actual_startup_verified","actual_handoff_verified",
             "actual_settlement_verified","closure_verified","teardown_verified","isolation_verified",
             "shutdown_confirmed","qualification_ready","native_called","controller_invoked","vm_touched",
             "activation_pin_present","driver_complete")


def startup(b=B,ticks=None):
    if ticks is None:ticks=tuple(b.origin+i for i in range(7))
    start,t1,a1,t2,a2,t3,a3=ticks
    first=e1.Message(b,1,"ready",e1.G,e1.R,b.guardian_to_recorder.label,b.nonce,t1,(0,start))
    second=e1.Message(b,2,"ready",e1.R,e1.G,b.recorder_to_guardian.label,b.nonce,t2,(1,a1))
    arm=e1.Message(b,3,"arm",e1.R,e1.G,b.recorder_to_guardian.label,b.nonce,t3,(2,a2))
    return (e1.Observation(b,1,e1.R,"startup_positive",start),
            e1.Observation(b,2,e1.G,"asserted",t1,first),e1.Observation(b,3,e1.R,"accepted",a1,first),
            e1.Observation(b,4,e1.R,"asserted",t2,second),e1.Observation(b,5,e1.G,"accepted",a2,second),
            e1.Observation(b,6,e1.R,"asserted",t3,arm),e1.Observation(b,7,e1.G,"accepted",a3,arm))


def fixture(b=B,start=None,ticks=None,first="expected_outcome",second="expected_outcome",neutral=NID,
            label="supplied_settlement_consistent"):
    start=startup(b) if start is None else start
    c=m.Context(b,neutral,start[-2].tick,start[-1].tick)
    if ticks is None:ticks=tuple(c.startup_accepted_tick+i for i in range(5))
    t1,a1,t2,a2,end=ticks
    one=m.Outcome(c,1,m.R,m.G,b.recorder_to_guardian.label,b.nonce,t1,(0,c.startup_accepted_tick),first)
    two=m.Outcome(c,2,m.G,m.R,b.guardian_to_recorder.label,b.nonce,t2,(1,a1),second)
    return (m.RoleObservation(c,1,m.R,"outcome_asserted",t1,one),
            m.RoleObservation(c,2,m.G,"peer_accepted",a1,one),
            m.RoleObservation(c,3,m.G,"outcome_asserted",t2,two),
            m.RoleObservation(c,4,m.R,"peer_accepted",a2,two),
            m.TerminalObservation(c,5,m.N,neutral,end,label,(m.Receipt(one,m.G,a1),m.Receipt(two,m.R,a2))))


class SettlementReviewTests(unittest.TestCase):
    def flags(self,r):
        self.assertIs(r["synthetic_only"],True)
        for flag in FALSE_FLAGS:self.assertIs(r[flag],False,flag)

    def run_fixture(self,b=B,start=None,events=None,neutral=NID):
        start=startup(b) if start is None else start
        gate=m.SettlementReview(b,start,neutral)
        for e in fixture(b,start,neutral=neutral) if events is None else events:
            self.flags(gate.observe(e))
        return gate

    def reject(self,index,mutation,events=None):
        events=fixture() if events is None else events
        gate=self.run_fixture(events=events[:index])
        r=gate.observe(mutation(events[index]))
        self.flags(r)
        self.assertEqual(r["result"],"not_ready")
        self.assertEqual(r["cleanup"],"cleanup_unverified")
        self.assertNotEqual(r["reason"],"incomplete_evidence")
        self.assertFalse(r["neutral_receipt_consistent"])
        self.assertEqual(r,gate.observe(events[index]))
        self.assertEqual(r,gate.finish())
        return r

    def test_expected_outcome_requires_matching_neutral_receipt_and_no_actual_authority(self):
        events=fixture();gate=m.SettlementReview(B,startup(),NID)
        self.flags(gate.snapshot())
        for index,e in enumerate(events[:-1]):
            r=gate.observe(e)
            self.flags(r)
            self.assertEqual(r["observations_consumed"],index+1)
            self.assertEqual(r["result"],"not_ready")
            self.assertEqual(r["cleanup"],"cleanup_unverified")
        two=gate.snapshot()
        self.assertEqual((two["role_assertions"],two["peer_acceptances"]),(2,2))
        self.assertFalse(two["neutral_receipt_consistent"])
        result=gate.observe(events[-1])
        self.assertEqual(result["result"],"supplied_handoff_evidence_consistent")
        self.assertEqual(result["cleanup"],"supplied_settlement_consistent")
        self.assertTrue(result["neutral_receipt_consistent"])
        self.assertEqual(result["original_arm_tick"],startup()[-2].tick)
        self.assertEqual(result["startup_accepted_tick"],startup()[-1].tick)
        self.assertEqual(result["original_deadline"],startup()[-2].tick+10*B.frequency)
        self.assertEqual(result["outer_deadline"],B.origin+15*B.frequency)
        self.flags(result)
        self.assertEqual(gate.finish(),result)
        self.assertEqual(self.run_fixture().finish(),result) # replay fixture, not fresh proof

    def test_known_negative_can_only_have_consistent_supplied_settlement(self):
        gate=self.run_fixture(events=fixture(first="known_negative_outcome",second="known_negative_outcome"))
        r=gate.finish()
        self.assertEqual(r["result"],"not_ready")
        self.assertEqual(r["reason"],"supplied_negative_outcome")
        self.assertEqual(r["cleanup"],"supplied_settlement_consistent")
        self.flags(r)
        later=gate.observe(fixture()[-1])
        self.assertEqual(later["reason"],"trailing_evidence")
        self.assertEqual(later["cleanup"],"cleanup_unverified")
        self.assertEqual(later,gate.finish())

    def test_e1_internal_replay_rejects_incomplete_trailing_and_caller_result(self):
        original=startup()
        variants=[original[:n] for n in range(7)]
        variants += [original+(original[-1],),original*2,list(original),{},
                     original[:2]+(replace(original[2],role=m.G),)+original[3:]]
        e1_gate=e1.StartupAdmission(B)
        for observation in original:e1_gate.observe(observation)
        report=e1_gate.finish()
        variants.append(report)
        for value in variants:
            gate=m.SettlementReview(B,value,NID)
            r=gate.snapshot()
            self.assertEqual(r["result"],"not_ready")
            self.assertEqual(r["cleanup"],"cleanup_unverified")
            self.assertFalse(r["startup_consistent"])
            self.assertEqual(r,gate.observe(fixture()[0]))
            self.flags(r)
        # The supplied E1 review was incomplete with a pending assertion.
        r=m.SettlementReview(B,original[:2],NID).snapshot()
        self.assertTrue(r["raw_uncertainty"])
        self.assertTrue(r["unresolved_peer_receipt_possible"])
        self.assertEqual(r["startup_pending_sequence"],1)

    def test_exact_derived_original_timing_and_exclusive_deadline_bounds(self):
        start=startup()
        c=fixture()[0].context
        deadline=c.arm_tick+10*B.frequency
        outer=B.origin+15*B.frequency
        self.assertLess(deadline,outer)
        self.assertEqual(self.reject(0,lambda e:replace(e,tick=c.startup_accepted_tick-1))["reason"],"invalid_clock")
        for tick in (deadline,deadline+1,outer,outer+1):
            for i in range(5):
                self.assertEqual(self.reject(i,lambda e,tick=tick:replace(e,tick=tick))["reason"],"invalid_clock")
        t=(c.startup_accepted_tick,c.startup_accepted_tick+1,c.startup_accepted_tick+2,
           c.startup_accepted_tick+3,deadline-1)
        self.assertEqual(self.run_fixture(events=fixture(ticks=t)).finish()["result"],
                         "supplied_handoff_evidence_consistent")
        # Even the latest valid E1 arm never gets an outer-bound extension.
        last=B.origin+5*B.frequency-1
        late=startup(B,(B.origin,B.origin+1,B.origin+2,B.origin+3,B.origin+4,last,last))
        c=fixture(B,late)[0].context
        final=c.arm_tick+10*B.frequency
        self.assertEqual(final,outer-1)
        ticks=(last,last,last,last,final-1)
        good=self.run_fixture(B,late,fixture(B,late,ticks)).finish()
        self.assertEqual(good["result"],"supplied_handoff_evidence_consistent")
        for end in (final,outer):
            bad=self.run_fixture(B,late,fixture(B,late,ticks[:-1]+(end,))).finish()
            self.assertEqual(bad["reason"],"invalid_clock")
            self.assertEqual(bad["cleanup"],"cleanup_unverified")

    def test_rollback_and_later_neutral_observation(self):
        events=fixture()
        for i in range(1,5):
            self.assertEqual(self.reject(i,lambda e,i=i:replace(e,tick=events[i-1].tick-1))["reason"],
                             "invalid_clock")
        self.assertEqual(self.reject(4,lambda e:replace(e,tick=events[3].tick))["reason"],"invalid_clock")
        start_tick=startup()[-1].tick
        # Discrete equal role ticks do not replace the exact accepted receipts.
        good=self.run_fixture(events=fixture(ticks=(start_tick,)*4+(start_tick+1,))).finish()
        self.assertEqual(good["result"],"supplied_handoff_evidence_consistent")

    def test_context_binding_neutral_domain_frequency_and_arm_identity(self):
        original=fixture()[0].context
        wrong=(replace(original,neutral=ident(9)),replace(original,arm_tick=original.arm_tick+1),
               replace(original,startup_accepted_tick=original.startup_accepted_tick+1))
        wrong += tuple(replace(original,startup=b) for b in (
            replace(B,clock_domain=ident(9)),replace(B,frequency=B.frequency+1),replace(B,origin=B.origin+1),
            replace(B,trial=ident(9)),replace(B,review=ident(9)),replace(B,guardian=ident(9)),replace(B,nonce=ident(9))))
        for context in wrong:
            for i in (0,4):
                self.reject(i,lambda e,context=context:replace(e,context=context))
            self.reject(1,lambda e,context=context:replace(e,outcome=replace(e.outcome,context=context)))
        for neutral in (B.guardian,B.trial,B.nonce,B.clock_domain,B.recorder_to_guardian.label,b"short",True):
            r=m.SettlementReview(B,startup(),neutral).snapshot()
            self.assertEqual(r["reason"],"invalid_neutral_identity")
            self.flags(r)

    def test_exact_role_sequence_direction_nonce_and_prior_receipt(self):
        class Number(int):pass
        class Role(str):pass
        events=fixture()
        for i in range(4):
            e=events[i]
            for value in (True,float(i+1),Number(i+1),i+2):
                self.reject(i,lambda x,value=value:replace(x,ordinal=value))
            for value in (float(e.tick),Number(e.tick),True):
                self.reject(i,lambda x,value=value:replace(x,tick=value))
            for value in (m.G if e.role==m.R else m.R,Role(e.role),m.N):
                self.reject(i,lambda x,value=value:replace(x,role=value))
            o=e.outcome
            fields=(("sender",m.G if o.sender==m.R else m.R),
                    ("receiver",m.G if o.receiver==m.R else m.R),
                    ("endpoint",ident(9)),("nonce",ident(9)),("sequence",True),
                    ("sequence",float(o.sequence)),("previous_receipt",(0,0)),
                    ("previous_receipt",(True,o.previous_receipt[1])),("label","settled"))
            for field,value in fields:
                self.reject(i,lambda x,field=field,value=value:replace(x,outcome=replace(x.outcome,**{field:value})))
        self.reject(0,lambda e:replace(e,outcome=replace(e.outcome,sent_tick=e.tick+1)))
        self.reject(2,lambda e:replace(e,outcome=replace(e.outcome,
                   previous_receipt=(1,e.outcome.previous_receipt[1]+1))))

    def test_neutral_type_identity_label_and_both_exact_receipts_required(self):
        events=fixture()
        gate=self.run_fixture(events=events[:4])
        r=gate.finish()
        self.assertEqual(r["reason"],"incomplete_evidence")
        self.assertEqual(r["cleanup"],"cleanup_unverified")
        self.assertEqual(r,gate.observe(events[-1]))
        self.reject(4,lambda e:m.RoleObservation(e.context,5,m.R,"settled",e.tick))
        for change in ({"role":m.R},{"neutral":ident(9)},{"label":True},{"label":"settled"},
                       {"ordinal":True},{"ordinal":6},{"receipts":()},
                       {"receipts":events[4].receipts[::-1]},
                       {"receipts":(events[4].receipts[0],)*2},
                       {"receipts":events[4].receipts+(events[4].receipts[0],)}):
            self.reject(4,lambda e,change=change:replace(e,**change))
        r1,r2=events[4].receipts
        for wrong in (replace(r2,receiver=m.G),replace(r2,accepted_tick=r2.accepted_tick+1),
                      replace(r2,outcome=replace(r2.outcome,label="known_negative_outcome")),
                      replace(r2,outcome=replace(r2.outcome,endpoint=ident(9)))):
            self.reject(4,lambda e,wrong=wrong:replace(e,receipts=(r1,wrong)))
        unverified=self.run_fixture(events=fixture(label="settlement_unverified")).finish()
        self.assertEqual(unverified["reason"],"settlement_unverified")
        self.assertTrue(unverified["raw_uncertainty"])
        self.assertEqual(unverified["cleanup"],"cleanup_unverified")

    def test_contradictory_role_outcomes_preserve_unresolved_assertion(self):
        events=fixture(second="known_negative_outcome")
        gate=self.run_fixture(events=events[:3])
        r=gate.snapshot()
        self.assertEqual(r["reason"],"outcome_disagreement")
        self.assertEqual((r["role_assertions"],r["peer_acceptances"],r["pending_sequence"]),(2,1,2))
        self.assertTrue(r["raw_uncertainty"])
        self.assertTrue(r["unresolved_peer_receipt_possible"])
        for event in events[3:]:self.assertEqual(gate.observe(event),r)
        self.assertEqual(r["cleanup"],"cleanup_unverified")
        self.flags(r)

    def test_unverified_delivery_actor_ambiguity_and_no_late_promotion(self):
        events=fixture()
        for prefix in (1,3):
            gate=self.run_fixture(events=events[:prefix])
            pending=events[prefix-1].outcome
            ambiguous=m.RoleObservation(pending.context,prefix+1,pending.sender,
                         "delivery_unverified",events[prefix].tick,pending)
            r=gate.observe(ambiguous)
            self.assertEqual(r["reason"],"delivery_unverified")
            self.assertEqual(r["pending_sequence"],pending.sequence)
            self.assertEqual(r["peer_acceptances"],pending.sequence-1)
            self.assertTrue(r["raw_uncertainty"])
            self.assertTrue(r["unresolved_peer_receipt_possible"])
            self.assertEqual(r,gate.observe(events[prefix]))
            self.assertEqual(r["cleanup"],"cleanup_unverified")
            self.reject(prefix,lambda e:replace(e,kind="delivery_unverified")) # wrong reporter
        for prefix in range(5):
            gate=self.run_fixture(events=events[:prefix])
            r=gate.observe(m.RoleObservation(events[0].context,prefix+1,m.G,"actor_unverified",events[prefix].tick))
            self.assertEqual(r["reason"],"actor_unverified")
            self.assertTrue(r["raw_uncertainty"])
            self.assertEqual(r,gate.observe(events[prefix]))
            self.flags(r)

    def test_truncation_replay_reorder_trailing_and_detached_output(self):
        events=fixture()
        for prefix in range(5):
            gate=self.run_fixture(events=events[:prefix]);r=gate.finish()
            self.assertEqual(r["reason"],"incomplete_evidence")
            if prefix in (1,3):self.assertTrue(r["raw_uncertainty"])
            for e in events[prefix:]:self.assertEqual(r,gate.observe(e))
        for index in range(4):
            self.reject(index,lambda e,index=index:events[index+1])
        for index in range(1,5):
            self.reject(index,lambda e,index=index:events[index-1])
        self.reject(3,lambda e:replace(events[1],ordinal=4,tick=e.tick))
        gate=self.run_fixture()
        before=gate.snapshot();report=gate.finish()
        report["original_deadline"]=report["outer_deadline"]+1
        report["actual_settlement_verified"]=True
        report["result"]="not_ready"
        self.assertEqual(gate.snapshot(),before)
        self.assertEqual(gate.finish(),before)
        r=gate.observe(events[-1])
        self.assertEqual(r["reason"],"trailing_evidence")
        self.assertEqual(r["cleanup"],"cleanup_unverified")
        self.assertEqual(r,gate.observe(events[0]))
        self.flags(r)

    def test_oversized_e1_record_keeps_bounded_prefix_uncertainty_but_never_admits(self):
        original=startup()
        for prefix in (2,4,6):
            asserted=original[prefix-1].message
            uncertain=e1.Observation(B,prefix+1,asserted.sender,"delivery_unverified",
                                     original[prefix].tick,asserted)
            bounded=original[:prefix]+(uncertain,)+(None,)*(8-prefix-1)
            before=m.SettlementReview(B,bounded,NID).snapshot()
            self.assertEqual(before["startup_evidence_scope"],"bounded_record")
            for extra in ((None,), (None,)*32):
                gate=m.SettlementReview(B,bounded+extra,NID)
                after=gate.snapshot()
                self.assertEqual(after["reason"],"invalid_startup_length")
                self.assertEqual(after["startup_evidence_scope"],"bounded_prefix_only")
                self.assertEqual(after["startup_reason"],before["startup_reason"])
                self.assertEqual(after["startup_pending_sequence"],asserted.sequence)
                self.assertEqual(after["startup_pending_sequence"],before["startup_pending_sequence"])
                self.assertTrue(after["raw_uncertainty"] and before["raw_uncertainty"])
                self.assertTrue(after["unresolved_peer_receipt_possible"] and before["unresolved_peer_receipt_possible"])
                self.assertFalse(after["startup_consistent"])
                self.assertIsNone(after["original_arm_tick"])
                self.assertEqual(after["cleanup"],"cleanup_unverified")
                self.assertEqual(after,gate.observe(fixture()[0]))
                self.flags(after)
            # Non-tuple input is not inspected, so report unavailable scope,
            # not a purported review of the supplied contents.
            unknown=m.SettlementReview(B,list(bounded),NID).snapshot()
            self.assertEqual(unknown["startup_evidence_scope"],"unavailable")
            self.assertEqual(unknown["result"],"not_ready")
        # Even a complete consistent seven-observation prefix cannot admit an
        # oversized record: the unreviewed tail is not evidence.
        gate=m.SettlementReview(B,original+(None,None),NID)
        r=gate.snapshot()
        self.assertEqual(r["reason"],"invalid_startup_length")
        self.assertEqual(r["startup_evidence_scope"],"bounded_prefix_only")
        self.assertFalse(r["startup_consistent"])
        self.assertIsNone(r["original_arm_tick"])
        self.assertEqual(r["cleanup"],"cleanup_unverified")
        self.assertEqual(r,gate.observe(fixture()[0]))
        self.flags(r)
