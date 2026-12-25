// RIPwned - https://t.me/ripwned
// @imwfso
/* entry.c — r0ce.sys P1 skeleton: DriverEntry, device object, dispatch wiring.
 * WDM, no KMDF. Device \\Device\\R0CE + \\DosDevices\\R0CE, SDDL admins+SYSTEM
 * (proto.h R0CE_DEVICE_SDDL). Guard runs at load; a failed guard does NOT fail
 * the load (ACS-P1-10: the driver answers STATUS_NOT_SUPPORTED everywhere). */
#include "r0ce.h"

/* Invented class GUID (wdmsec.h asks for one; no relevant class exists). */
static const GUID g_r0ce_devclass_guid = {
    0x9f26b3b8, 0x6c0b, 0x4b0e, { 0xa1, 0x2d, 0x0f, 0x5b, 0x9c, 0x7e, 0x41, 0xd2 }
};

NTSTATUS R0ceDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = (sp->MajorFunction == IRP_MJ_CREATE) ? FILE_OPENED : 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

VOID R0ceUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symName;

    RtlInitUnicodeString(&symName, R0CE_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symName);

    if (DriverObject->DeviceObject != NULL)
        IoDeleteDevice(DriverObject->DeviceObject);

    DbgPrint("[r0ce] unloaded\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING devName, symName, sddl;
    PDEVICE_OBJECT deviceObject = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlInitUnicodeString(&devName, R0CE_DEVICE_NAME);
    RtlInitUnicodeString(&symName, R0CE_SYMLINK_NAME);
    RtlInitUnicodeString(&sddl, R0CE_DEVICE_SDDL);

    status = IoCreateDeviceSecure(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                                  FILE_DEVICE_SECURE_OPEN, FALSE, &sddl,
                                  &g_r0ce_devclass_guid, &deviceObject);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[r0ce] IoCreateDeviceSecure failed %08x\n", status);
        return status;
    }
    deviceObject->Flags |= DO_BUFFERED_IO;

    status = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[r0ce] IoCreateSymbolicLink failed %08x\n", status);
        IoDeleteDevice(deviceObject);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = R0ceDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = R0ceDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = R0ceDispatchCtl;
    DriverObject->DriverUnload = R0ceUnload;

    status = R0ceRunGuard();
    DbgPrint("[r0ce] loaded: guard=%s cause=%u build=%u ubr=%u (want %u.%u)\n",
             NT_SUCCESS(status) ? "PASS" : "FAIL", g_r0ce_guard_cause,
             g_r0ce_build, g_r0ce_ubr,
             (ULONG)R0CE_OFF_BUILD_NUMBER, (ULONG)R0CE_OFF_BUILD_UBR);
    return STATUS_SUCCESS;
}
