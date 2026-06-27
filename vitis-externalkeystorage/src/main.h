/*
 * main.h
 *
 * Declarations for the PUF external-key-storage provisioning application
 * (SecureFPGADrone / IoD-FPGA-PUF). Derived from the AMD XAPP1333 reference
 * design; see main.c for the SecureFPGADrone additions.
 */

#ifndef SRC_MAIN_H_
#define SRC_MAIN_H_

#include <stdint.h>
#include <stdbool.h>

#define USER_EFUSE_BASEADDRESS      0xFFCC1020u
#define QSPI_USERDATA_BASEADDRESS   0x3FFFFFFu

#define GCM_IV_OFFSET               0u
#define GCM_IV_SIZE                 12u
#define BLOB_ID_OFFSET              (GCM_IV_SIZE)
#define BLOB_ID_SIZE                1u
#define BLOB_DATA_OFFSET            (GCM_IV_SIZE + BLOB_ID_SIZE)
#define BLOB_DATA_SIZE              32u
#define GCM_TAG_OFFSET              (GCM_IV_SIZE + BLOB_ID_SIZE + BLOB_DATA_SIZE)
#define GCM_TAG_SIZE                16u
#define FILE_NAME_SIZE              16u
/* This padding is required because the CSU only works on 32-bit boundaries. */
#define PADDING                     3u
#define KEY_BLOB_SIZE               (GCM_IV_SIZE + BLOB_ID_SIZE + \
                                     BLOB_DATA_SIZE + GCM_TAG_SIZE)

/* Bit zero location in big endian format. */
#define BE_BIT0 (0x01u)

/* Number of bits in a single user eFUSE. An 8-bit key ID maps to one bit:
 * ID = fuse_index * 32 + bit_index, so IDs 0..255 cover user eFUSEs 0..7. */
#define BITS_IN_USER_EFUSE (32u)


void init_system();
void ByteFlip(u32 *address, u32 size);
void main_loop();
void process_input();
void read_menu_command(char *dest, u32 max_chars, u8 first_char);
u32  uart_recv(u8 *rx_buffer, u32 max_bytes);
u8   get_uart_char();
u32 get_uart_hex_byte(u8 *dest);
u32  get_uart_hex_data(u8 *rx_buffer, u32 size);
void xil_print_hex_block(u8 *buffer, u32 size);
void print_banner();
void print_menu();
void encrypt_user_data();
void decrypt_user_data();
void GetFileName(u8 max_chars, u8 dest[]);
bool OpenSdFile(char* file, u8 access);
bool ValidateId(u8 id);

#endif /* SRC_MAIN_H_ */
