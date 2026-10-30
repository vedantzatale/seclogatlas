"""FR-02, FR-04, FR-05: LANL rows map to the contract with consistent roles and no invented values."""

import pytest

from seclog_atlas.contracts import EventOutcome, QualityCode
from seclog_atlas.ingestion.lanl import RowParseError, parse_auth, parse_dns, parse_netflow, parse_process


def codes(flags):
    return {(f.code, f.field) for f in flags}


def test_auth_roles_and_outcome():
    fields, flags = parse_auth("3600,U101@DOM1,U102@DOM1,C17,C305,NTLM,Network,LogOn,Fail".split(","))
    assert fields["user_id"] == "U101@DOM1" and fields["target_user_id"] == "U102@DOM1"
    assert (fields["src_host_id"], fields["dst_host_id"], fields["host_id"]) == ("C17", "C305", "C305")
    assert fields["event_action"] == "auth_logon" and fields["outcome"] == EventOutcome.FAILURE
    assert fields["raw_attributes"]["auth_type"] == "NTLM"
    assert flags == []


def test_auth_placeholders_become_none_with_flags_not_guesses():
    fields, flags = parse_auth("8500,?,?,C99,C586,?,?,?,?".split(","))
    assert fields["user_id"] is None and fields["target_user_id"] is None
    assert fields["event_action"] == "auth_unknown" and fields["outcome"] == EventOutcome.UNKNOWN
    assert {(QualityCode.PLACEHOLDER_ENTITY, "user_id"), (QualityCode.PLACEHOLDER_ENTITY, "target_user_id"),
            (QualityCode.PLACEHOLDER_ENTITY, "event_action"),
            (QualityCode.UNPARSEABLE_FIELD, "outcome")} <= codes(flags)
    assert fields["raw_attributes"]["src_user"] == "?"


def test_auth_missing_destination_flags_derived_host():
    fields, flags = parse_auth("1,U1@D,U1@D,C1,,K,N,LogOn,Success".split(","))
    assert fields["host_id"] is None
    assert {(QualityCode.MISSING_FIELD, "dst_host_id"), (QualityCode.MISSING_FIELD, "host_id")} <= codes(flags)


def test_anonymous_logon_is_a_real_principal_not_a_placeholder():
    fields, flags = parse_auth("1,ANONYMOUS LOGON@C586,ANONYMOUS LOGON@C586,C1,C586,NTLM,Network,LogOn,Success"
                               .split(","))
    assert fields["user_id"] == "ANONYMOUS LOGON@C586" and flags == []


def test_process_start_end():
    fields, _ = parse_process("3640,U101@DOM1,C305,P4021,Start".split(","))
    assert (fields["host_id"], fields["process_name"], fields["event_action"]) == ("C305", "P4021", "process_start")
    fields, flags = parse_process("3640,U101@DOM1,C305,P4021,Paused".split(","))
    assert fields["event_action"] == "process_unknown" and (QualityCode.UNPARSEABLE_FIELD, "event_action") in codes(flags)


def test_dns_resolved_computer_is_both_query_and_destination_host():
    fields, _ = parse_dns("3650,C305,C1024".split(","))
    assert (fields["host_id"], fields["dns_query"], fields["dst_host_id"]) == ("C305", "C1024", "C1024")


def test_netflow_numeric_fields_parsed_and_ports_kept_as_tokens():
    fields, _ = parse_netflow("3655,12,C305,N2001,C1024,445,6,40,18000".split(","))
    assert fields["src_port"] == "N2001" and fields["dst_port"] == "445"
    assert fields["raw_attributes"]["byte_count"] == 18000


def test_netflow_non_numeric_counts_reject_the_row():
    with pytest.raises(RowParseError, match="byte_count"):
        parse_netflow("3655,12,C305,N2001,C1024,445,6,40,lots".split(","))
