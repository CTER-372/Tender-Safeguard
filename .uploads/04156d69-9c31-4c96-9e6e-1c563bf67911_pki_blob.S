/* 把证书塞进只读段，不经过 C 数组（体积更小、链接后可被 objcopy 定位）
 * 用法：放进内核或 daemon 的源文件列表里一起编译
 *      as -o pki_blob.o pki_blob.S
 * 得到符号：
 *      cter_root_der_blob / cter_root_der_blob_end
 *      cter_ca_der_blob   / cter_ca_der_blob_end
 */
    .section .rodata.cter_pki, "a"

    .global cter_root_der_blob
    .global cter_root_der_blob_end
cter_root_der_blob:
    .incbin "der/00_root.der"
cter_root_der_blob_end:

    .global cter_ca_der_blob
    .global cter_ca_der_blob_end
cter_ca_der_blob:
    .incbin "der/01_ca.der"
cter_ca_der_blob_end:

    .section .note.GNU-stack, "", @progbits
