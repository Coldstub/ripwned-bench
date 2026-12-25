// RIPwned - https://t.me/ripwned
// @imwfso
// probe: replicate the shellcode's PEB walk, print what each hop lands on
#include <windows.h>
#include <stdio.h>

typedef struct _MY_LDR_ENTRY
{
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
} MY_LDR_ENTRY;

int main()
{
    ULONG_PTR peb = __readgsqword(0x60);
    ULONG_PTR ldr = *(ULONG_PTR*)(peb + 0x18);
    printf("PEB %p Ldr %p\n", (void*)peb, (void*)ldr);

    LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x10);
    int i = 0;
    for (LIST_ENTRY* e = head->Flink; e != head && i < 8; e = e->Flink, i++)
    {
        MY_LDR_ENTRY* entry = (MY_LDR_ENTRY*)e;
        wprintf(L"[%d] entry=%p base=%p\n", i, e, entry->DllBase);
    }

    ULONG_PTR rax = ldr;
    rax = *(ULONG_PTR*)(rax + 0x10);
    printf("hop0 (head Flink) -> %p\n", (void*)rax);
    rax = *(ULONG_PTR*)rax;
    printf("hop1 -> %p\n", (void*)rax);
    rax = *(ULONG_PTR*)rax;
    printf("hop2 -> %p  DllBase=%p\n", (void*)rax, *(void**)(rax + 0x30));
    return 0;
}
