// RIPwned - https://t.me/ripwned
// @imwfso
/* ioctl.c — IOCTL_R0CE_CTL (METHOD_BUFFERED) dispatcher. P1 skeleton:
 * PING only; every other command is refused with a well-formed R0CE_RSP_HDR.
 *
 * Buffer shape (proto.h): SystemBuffer = request (R0CE_REQ_HDR + body), the
 * response (R0CE_RSP_HDR + body) is written at offset 0 of SystemBuffer and
 * the I/O manager copies OutputBufferLength bytes back to the caller.
 *
 * Status convention: for any request we could parse we complete the IRP with
 * STATUS_SUCCESS and carry the verdict in rsp.status (NTSTATUS value); UM
 * reads it out of the header. Malformed transport (wrong IOCTL code, output
 * too small to hold a header) fails at the IRP level. */
#include "r0ce.h"

NTSTATUS R0ceDispatchCtl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID sysbuf = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS irp_status = STATUS_SUCCESS;
    ULONG_PTR info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (code != IOCTL_R0CE_CTL) {
        /* BULK_READ / BULK_WRITE are not in this slice. */
        irp_status = STATUS_NOT_SUPPORTED;
        goto done;
    }

    if (sysbuf == NULL || out_len < sizeof(R0CE_RSP_HDR)) {
        irp_status = STATUS_BUFFER_TOO_SMALL;
        goto done;
    }

    {
        R0CE_RSP_HDR *rsp = (R0CE_RSP_HDR *)sysbuf;
        R0CE_REQ_HDR req;
        RtlZeroMemory(&req, sizeof(req));
        BOOLEAN have_req = (in_len >= sizeof(R0CE_REQ_HDR));
        ULONG body_cap;

        if (have_req)
            RtlCopyMemory(&req, sysbuf, sizeof(req));

        rsp->magic = R0CE_MAGIC;
        rsp->ver = R0CE_PROTO_VER;
        rsp->reserved = 0;
        rsp->seq = have_req ? req.seq : 0;
        rsp->status = (uint32_t)STATUS_SUCCESS;
        rsp->body_bytes = 0;
        rsp->flags = 0;
        info = sizeof(R0CE_RSP_HDR);

        body_cap = (out_len > sizeof(R0CE_RSP_HDR)) ? (out_len - sizeof(R0CE_RSP_HDR)) : 0;

        if (!have_req) {
            rsp->status = (uint32_t)STATUS_INFO_LENGTH_MISMATCH;
        } else if (req.magic != R0CE_MAGIC) {
            rsp->status = (uint32_t)STATUS_INVALID_PARAMETER;
        } else if (req.ver != R0CE_PROTO_VER) {
            rsp->status = (uint32_t)STATUS_REVISION_MISMATCH;
        } else if (req.body_in != in_len - sizeof(R0CE_REQ_HDR)) {
            rsp->status = (uint32_t)STATUS_INFO_LENGTH_MISMATCH;
        } else if (!g_r0ce_guard_ok) {
            /* ACS-P1-10: nothing is served until the offsets guard passed. */
            rsp->status = (uint32_t)STATUS_NOT_SUPPORTED;
        } else {
            switch (req.cmd) {
            case R0CE_CMD_PING:
                if (req.body_in != 0) {
                    rsp->status = (uint32_t)STATUS_INFO_LENGTH_MISMATCH;
                } else if (body_cap < sizeof(R0CE_PING_RSP)) {
                    rsp->status = (uint32_t)STATUS_BUFFER_TOO_SMALL;
                } else {
                    R0CE_PING_RSP *p = (R0CE_PING_RSP *)((PUCHAR)sysbuf + sizeof(R0CE_RSP_HDR));
                    p->proto_ver = R0CE_PROTO_VER;
                    p->nt_build = g_r0ce_build;
                    p->features = R0CE_P1_FEATURES;
                    p->reserved = 0;
                    rsp->body_bytes = sizeof(R0CE_PING_RSP);
                    info = sizeof(R0CE_RSP_HDR) + sizeof(R0CE_PING_RSP);
                    rsp->status = (uint32_t)STATUS_SUCCESS;
                }
                break;

            case R0CE_CMD_FREEZE_SET:   /* P2 — reserved */
            case R0CE_CMD_FREEZE_CLR:
            case R0CE_CMD_FREEZE_LIST:
            case R0CE_CMD_STEALTH:      /* P3 — reserved */
            case R0CE_CMD_HV_PROBE:     /* P5 — reserved */
            case R0CE_CMD_HV_COVERAGE:
                rsp->status = (uint32_t)STATUS_NOT_SUPPORTED;
                break;

            default:
                /* P1 commands not in this slice (ATTACH..ACC_LIST, bulk) and
                 * anything unknown. */
                rsp->status = (uint32_t)STATUS_INVALID_DEVICE_REQUEST;
                break;
            }
        }
    }

done:
    Irp->IoStatus.Status = irp_status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return irp_status;
}
