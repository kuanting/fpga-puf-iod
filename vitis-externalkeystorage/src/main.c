/******************************************************************************
*
* Copyright (C) 2009 - 2014 Xilinx, Inc.  All rights reserved.
*
* Permission is hereby granted, free of charge, to any person obtaining a copy
* of this software and associated documentation files (the "Software"), to deal
* in the Software without restriction, including without limitation the rights
* to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
* copies of the Software, and to permit persons to whom the Software is
* furnished to do so, subject to the following conditions:
*
* The above copyright notice and this permission notice shall be included in
* all copies or substantial portions of the Software.
*
* Use of the Software is limited solely to applications:
* (a) running on a Xilinx device, or
* (b) that interact with a Xilinx device through a bus or interconnect.
*
* THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
* IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
* FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
* XILINX  BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
* WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF
* OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
* SOFTWARE.
*
* Except as contained in this notice, the name of the Xilinx shall not be used
* in advertising or otherwise to promote the sale, use or other dealings in
* this Software without prior written authorization from Xilinx.
*
******************************************************************************/

/*
 * main.c: PUF external-key-storage provisioning application with PetaLinux
 *         boot hand-off (SecureFPGADrone / IoD-FPGA-PUF).
 *
 * This is a bare-metal (standalone) Cortex-A53 application derived from the
 * AMD XAPP1333 "External Secure Storage Using the PUF" reference design. It
 * runs at power-up as the provisioning BOOT.BIN and drives the Configuration
 * Security Unit (CSU): it regenerates the device-unique PUF Key Encryption
 * Key (KEK), wraps/unwraps a user key as an AES-256-GCM black key, and stores
 * the encrypted blob on the SD card.
 *
 * SecureFPGADrone additions over the stock XAPP1333 demo:
 *   - csu_jtag_debug_unlock(): re-opens the JTAG/CSU debug path under secure
 *     boot so the PUF/AES path is reachable from software (see paper Sec. VI-A
 *     and XAPP1323).
 *   - The "pufboot" console command (switch_to_linux_boot() +
 *     system_soft_reset()): after the PUF black key has been written to the SD
 *     card, it renames the FAT boot images and soft-resets so the BootROM
 *     chain-loads the PetaLinux image. PetaLinux then imports the PUF-sealed
 *     key (see petalinux/recipes-apps/puf-key-import). This is how a running
 *     Linux gains access to a key sealed by the on-chip PUF, which the vendor
 *     flow otherwise exposes only to the secure-boot ROM.
 *   - Lightweight profiler hooks (prof_*) used to obtain the tick-accurate
 *     PUF/AES-GCM timings reported in the paper.
 *
 * The actual PUF/CSU primitives (puf_encrypt/puf_decrypt in puf_user_data.*)
 * come from the XAPP1333 reference design and are NOT redistributed here; see
 * the README for how to obtain them and drop these files in.
 *
 * UART is configured by the BootROM/BSP to 115200 baud (PS UART).
 */

#include <stdio.h>
#include <string.h>
#include "profiler.h"
#include "xil_types.h"
#include "xparameters.h"
#include "platform.h"
#include "xil_printf.h"
#include "xuartps.h"
#include "xil_mem.h"
#include "xil_io.h"
#include "main.h"
#include "puf_user_data.h"

/* SD Card Required Files. */
#include "xsdps.h"
#include "ff.h"
#include "xil_cache.h"

/* Simulate a fuse is blown when this ID is selected. */
#define SIMULATION_ID 0xFFu

#define BOOT_CURRENT "0:/BOOT.BIN"
#define BOOT_LINUX   "0:/LINUX.BIN"
#define BOOT_PROV    "0:/PROV.BIN"

#define CRL_APB_RESET_CTRL 0xFF5E0218U
#define CRL_APB_RESET_CTRL_SOFT_RESET_MASK 0x00000010U

/*
 * CSU / CRL_APB register writes that re-open the JTAG and CSU debug path so the
 * PUF and AES-GCM engine stay reachable from software after secure boot.
 *
 * Under PUF-based secure boot (RSA_EN burned) the JTAG *boot mode* is
 * permanently disabled by eFUSE, but the JTAG/DAP debug interface is only
 * temporarily locked by the default secure-boot policy and may be re-enabled by
 * authenticated software (paper Sec. VI-A; XAPP1323, JTAG re-enable). Without
 * this sequence the provisioning app cannot drive the CSU crypto interface.
 * These registers live in the CSU block (0xFFCA_xxxx) and CRL_APB (0xFF5E_xxxx);
 * see the Zynq UltraScale+ TRM (UG1085) for the exact bit fields. Values and
 * write order are hardware-critical and must not be changed.
 */
#define CSU_BASEADDR             0xFFCA0000U
#define CSU_JTAG_SEC             (CSU_BASEADDR + 0x0030U)
#define CSU_JTAG_DAP_CFG         (CSU_BASEADDR + 0x0038U)
#define CSU_JTAG_CHAIN_CFG       (CSU_BASEADDR + 0x003CU)
#define CSU_PCAP_PROG            (CSU_BASEADDR + 0x3000U)
#define CRL_APB_DBG_LPD_CTRL     0xFF5E00B0U
#define CRL_APB_RST_LPD_DBG      0xFF5E0240U

static void csu_jtag_debug_unlock(void);


// Uart Data Structure
XUartPs_Config *UartPS_Config;
XUartPs UartPS;
static bool pufboot_requested = false;

// AES Parameters and Data
u8  aes_iv[GCM_IV_SIZE];
u8  unencrypted_data[GCM_IV_SIZE + BLOB_ID_SIZE + BLOB_DATA_SIZE + PADDING
                     + GCM_TAG_SIZE] __attribute__((aligned(64)));
u8  encrypted_data[GCM_IV_SIZE + BLOB_ID_SIZE + BLOB_DATA_SIZE + PADDING
                   + GCM_TAG_SIZE] __attribute__((aligned(64)));
u8  file_name[FILE_NAME_SIZE] = {0u};

// PUF Instance
XilSKey_Puf PufInstance;
XSecure_Aes AesInstance;
XCsuDma CsuDma;

/* SD Card State Machine */
typedef enum
{
   /** Mount the SD card. */
   SD_MOUNT,

   /** Open the file. */
   SD_OPEN_FILE,

   /** Look at the beginning of the file. */
   SD_FILE_BEGIN,

   /** Write the encrypted key to the SD card. */
   SD_WRITE,

   /** Read the encrypted key from the SD card. */
   SD_READ,

   /** Close the SD card. */
   SD_CLOSE,

   /** Number of state in the SD card state machine. */
   SD_STATES

} SD_STATE_MACHINE;

static bool switch_to_linux_boot(void);
static void system_soft_reset(void);


/************************************************
 * Mainline
 ************************************************/
int main()
{
   csu_jtag_debug_unlock();

   init_system();

   print_banner();
   main_loop();

   cleanup_platform();
   return 0;
}

/************************************************
 * Re-open the JTAG/CSU debug path under secure boot.
 * See the CSU_* / CRL_APB_* macros above for rationale.
 ************************************************/
static void csu_jtag_debug_unlock(void)
{
   Xil_Out32(CSU_JTAG_DAP_CFG,     0x3FU);
   Xil_Out32(CSU_JTAG_CHAIN_CFG,   0xFFU);
   Xil_Out32(CSU_JTAG_SEC,         0x3U);
   Xil_Out32(CRL_APB_DBG_LPD_CTRL, 0x01002002U);
   Xil_Out32(CRL_APB_RST_LPD_DBG,  0x0U);
   Xil_Out32(CSU_PCAP_PROG,        0x1U);
}


/************************************************
 * System initialization
 ************************************************/
void init_system() {

	// Basic Initialization
	init_platform();

	// Uart Initialization
	UartPS_Config = XUartPs_LookupConfig(XPAR_PSU_UART_0_DEVICE_ID);
	XUartPs_CfgInitialize(&UartPS, UartPS_Config, UartPS_Config->BaseAddress);
}

/************************************************
 * Main loop - while (forever)
 ************************************************/
void main_loop() {
	while(!pufboot_requested) {
		print_menu();
		process_input();
	}
}

/************************************************
 * Input process subroutine
 ************************************************/
void process_input() {
	u8  rx_char;

	// Wait for an input. If there is one process it
	rx_char = get_uart_char();

	// Process input
	switch (rx_char) {
		case '1': {
            prof_reset();
            encrypt_user_data();
            int fr = prof_dump_to_sd("prof.log");
            xil_printf("[PROF] dump fr=%d\r\n", fr);
            break;
        }
		case '2': {
            prof_reset();
            decrypt_user_data();
            int fr = prof_dump_to_sd("prof.log");
            xil_printf("[PROF] dump fr=%d\r\n", fr);
            break;
        }
		case 'p':
		case 'P': {
			char cmd[16];
			read_menu_command(cmd, sizeof(cmd), rx_char);
			if ((strcmp(cmd, "pufboot") == 0) ||
			    (strcmp(cmd, "PUFBOOT") == 0)) {
				xil_printf("Switching SD boot image to PetaLinux...\r\n");
				if (switch_to_linux_boot()) {
					system_soft_reset();
				}
			}
			break;
		}
        default:
            break;
    }
}

void read_menu_command(char *dest, u32 max_chars, u8 first_char) {
	u32 char_cnt = 0;
	u8 current_char = first_char;

	while (char_cnt < (max_chars - 1u)) {
		if ((current_char == '\r') || (current_char == '\n')) {
			break;
		}

		dest[char_cnt++] = (char)current_char;
		xil_printf("%c", current_char);
		current_char = get_uart_char();
	}

	dest[char_cnt] = '\0';
	xil_printf("\r\n");
}

static bool switch_to_linux_boot(void)
{
	FATFS fatfs;
	FILINFO fno;
	FRESULT result;

	result = f_mount(&fatfs, "0:/", 1);
	if (result != FR_OK) {
		xil_printf("SD mount failed: %d\r\n", result);
		return false;
	}

	result = f_stat(BOOT_LINUX, &fno);
	if (result != FR_OK) {
		xil_printf("Missing %s: %d\r\n", BOOT_LINUX, result);
		return false;
	}

	(void)f_unlink(BOOT_PROV);

	result = f_rename(BOOT_CURRENT, BOOT_PROV);
	if (result != FR_OK) {
		xil_printf("Rename %s to %s failed: %d\r\n",
		           BOOT_CURRENT, BOOT_PROV, result);
		return false;
	}

	result = f_rename(BOOT_LINUX, BOOT_CURRENT);
	if (result != FR_OK) {
		xil_printf("Rename %s to %s failed: %d\r\n",
		           BOOT_LINUX, BOOT_CURRENT, result);
		return false;
	}

	xil_printf("Boot image switched. Resetting into PetaLinux...\r\n");
	return true;
}

static void system_soft_reset(void)
{
	u32 reg = Xil_In32(CRL_APB_RESET_CTRL);

	Xil_Out32(CRL_APB_RESET_CTRL,
	          reg | CRL_APB_RESET_CTRL_SOFT_RESET_MASK);

	while (1) {
		;
	}
}

/****************************************************
 * Subroutine for reading a single byte in hex from uart
 ****************************************************/
u8 get_uart_char() {
	u8 rx_data;
	u32 receive_count = 0;

	while(receive_count == 0) {
		receive_count += XUartPs_Recv(&UartPS, &rx_data, 1);
	}
	return rx_data;
}

/****************************************************
 * Subroutine for reading a single byte in hex from uart
 ****************************************************/
u32 get_uart_hex_byte(u8 *dest) {
	u32 nibble_count = 0;
	u32 Index;
	u8  rx_data;

	*dest = 0;

	while(nibble_count < 2) {
		rx_data = get_uart_char();
		xil_printf("%c", rx_data);
		if ((rx_data >= '0') &&  (rx_data <= '9')) {
			*dest = *dest << 4 | (rx_data - '0');
			nibble_count++;
		}
		if ((rx_data >= 'a') &&  (rx_data <= 'f')) {
			*dest =  *dest << 4 | (rx_data - 'a' + 10);
			nibble_count++;
		}
		if ((rx_data >= 'A') &&  (rx_data <= 'F')) {
			*dest =  *dest << 4 | (rx_data - 'A' + 10);
			nibble_count++;
		}
		if (rx_data == '\r') {
			xil_printf("\n");
			break;
		}
	}

	for(Index=nibble_count; Index < 2; Index ++) {
		*dest = *dest >> 4;
	}

	return nibble_count;
}

/****************************************************
 * Subroutine for reading 96-bit IV from uart in hex
 ****************************************************/
u32 get_uart_hex_data(u8 *rx_buffer, u32 size) {
	u32 nibble_rxd;
	u32 byteCount = 0;

	while(byteCount < size) {
		nibble_rxd = get_uart_hex_byte(&rx_buffer[byteCount]);
		if (nibble_rxd > 0) {
			byteCount++;
		}
		if (nibble_rxd < 2) {
			break;
		}
	}

	/* Make sure we always have full words, because the CSU DMA
	 * only works on 32-bit data
	 */
	for( ; byteCount % 4 != 0; byteCount++) {
		rx_buffer[byteCount] = 0;
	}

	return byteCount;
}

/****************************************************
 * Subroutine for printing NULL terminated string
 ****************************************************/
void xil_print_hex_block(u8 *buffer, u32 size) {
	u32 i;

	for(i=0; i < size; i++) {
		xil_printf("%02x", buffer[i]);
	}
	xil_printf("\n\r");
}

/************************************************
 * Print DEMO's banner
 ************************************************/
void print_banner() {
	xil_printf("\n\r");
	xil_printf("XILINX PUF-BASED USER KEY ENCRYPTION DEMO\n\r");
	xil_printf("=========================================\n\r");
}

/************************************************
 * Print the menu
 ************************************************/
void print_menu() {
	xil_printf("\n\r");
	xil_printf("(1) Encrypt key\n\r");
	xil_printf("(2) Decrypt key\n\r");
	xil_printf("(pufboot) Continue to PetaLinux boot\n\r");
}

/************************************************
 * Encrypt user data using the PUF KEK
 ************************************************/
void encrypt_user_data() {

	// Collect Inputs
	xil_printf("\n\rEnter a 96 bit IV as %d hex digits : ", 2 * GCM_IV_SIZE);
	get_uart_hex_data(&unencrypted_data[GCM_IV_OFFSET], GCM_IV_SIZE);

	xil_printf("\n\rEnter an 8 bit Key ID as %d hex digits : ", 2*BLOB_ID_SIZE);
	get_uart_hex_data(&unencrypted_data[BLOB_ID_OFFSET],  BLOB_ID_SIZE);

	xil_printf("\n\rEnter the AES key: ");
	get_uart_hex_data(&unencrypted_data[BLOB_DATA_OFFSET], BLOB_DATA_SIZE);

   /* Extract the file name for storing the key on the SD card. */
   xil_printf("\n\rEnter a file name up to %d characters : ", FILE_NAME_SIZE);
   GetFileName(FILE_NAME_SIZE, file_name);

	xil_printf("\n\r\n\r");
	xil_printf("Unencrypted Key Blob\n\r");
	xil_printf("---------------------\n\r");
	xil_printf("IV: ");
	xil_print_hex_block(&unencrypted_data[GCM_IV_OFFSET], GCM_IV_SIZE);
	xil_printf("KEY ID: ");
	xil_print_hex_block(&unencrypted_data[BLOB_ID_OFFSET], BLOB_ID_SIZE);
	xil_printf("KEY: ");
	xil_print_hex_block(&unencrypted_data[BLOB_DATA_OFFSET], BLOB_DATA_SIZE);
	xil_printf("\n\r\n\r");

	/* Encryption */
   xil_printf("Encrypting the ID and AES key with the PUF's device-unique key");
   xil_printf("...\r\n");
	puf_encrypt(&unencrypted_data[GCM_IV_OFFSET], 
               &encrypted_data[BLOB_ID_OFFSET],
               &unencrypted_data[BLOB_ID_OFFSET],
               (BLOB_ID_SIZE + BLOB_DATA_SIZE + PADDING));

	// Copy the IV over from the unencrypted data
	Xil_MemCpy(&encrypted_data[GCM_IV_OFFSET], &unencrypted_data[GCM_IV_OFFSET],
              GCM_IV_SIZE);

   xil_printf("ENCRYPTED KEY BLOB: ");
	xil_print_hex_block(encrypted_data, (KEY_BLOB_SIZE + PADDING));
	xil_printf("\n\r\n\r");

   /* Copy the data blob to the SD card. */
   xil_printf("Writing the key blob to the SD card...\r\n");
   OpenSdFile((char*)file_name, FA_CREATE_NEW);

   /* Flush the file name array for the next read or write. */
   for (uint8_t i = 0u; i < FILE_NAME_SIZE; i++)
   {
      /* Clear the current byte of the file name array. */
      file_name[i] = 0u;
   }
}


/************************************************
 * Decrypt user data using the PUF KEK
 ************************************************/
void decrypt_user_data() {

   /* Stores the result of the decryption. */
	s32 decrypt_status;

   /* Indicates whether or not the SD read was performed. */
   bool read_ok = false;


   /* Extract the file name for reading the key from the SD card. */
   xil_printf("\n\rEnter a file name up to %d characters : ", FILE_NAME_SIZE);
   GetFileName(FILE_NAME_SIZE, file_name);

   /* Read in the file from the SD card. */
   read_ok = OpenSdFile((char*)file_name, FA_OPEN_EXISTING);

   /* Flush the file name array for the next read or write. */
   for (uint8_t i = 0u; i < FILE_NAME_SIZE; i++)
   {
      /* Clear the current byte of the file name array. */
      file_name[i] = 0u;
   }

   /* Only decrypt the data if the file was read. */
   if (read_ok)
   {
      xil_printf("ENCRYPTED KEY BLOB: ");
      xil_print_hex_block(encrypted_data, (KEY_BLOB_SIZE + PADDING));
      xil_printf("\n\r\n\r");
      
      /* Now decrypt the ID and key. */
      decrypt_status = puf_decrypt(&encrypted_data[GCM_IV_OFFSET],
            &unencrypted_data[BLOB_ID_OFFSET],
            &encrypted_data[BLOB_ID_OFFSET],
            (BLOB_ID_SIZE + BLOB_DATA_SIZE + PADDING),
            &encrypted_data[GCM_IV_SIZE + BLOB_ID_SIZE + BLOB_DATA_SIZE 
                            + PADDING]);

      /* Copy the IV into the unencrypted buffer. */
      Xil_MemCpy(unencrypted_data, encrypted_data, GCM_IV_SIZE);

      xil_printf("Decrypted Key Blob\n\r");
      xil_printf("-------------------\n\r");
      xil_printf("IV: ");
      xil_print_hex_block(&unencrypted_data[GCM_IV_OFFSET], GCM_IV_SIZE);
      xil_printf("KEY ID: ");
      xil_print_hex_block(&unencrypted_data[BLOB_ID_OFFSET], BLOB_ID_SIZE);
      xil_printf("KEY: ");
      xil_print_hex_block(&unencrypted_data[BLOB_DATA_OFFSET], BLOB_DATA_SIZE);
      xil_printf("\n\r\n\r");

      if (decrypt_status != XST_SUCCESS)
      {
         xil_printf("GCM-AUTHENTICATION FAILED! Revocation penalty!\n\r");
      }
      else
      {
         xil_printf("GCM-AUTHENTICATION PASSED!\n\r");

         /* Check if the data ID is valid. */
         if (ValidateId(unencrypted_data[BLOB_ID_OFFSET]))
         {
            /* Indicate the IDs match. */
            xil_printf("ID is valid! Key blob is safe for use.\r\n\r\n");
         }

         /* Otherwise, the IDs do not match. */
         else
         {
            /* Print a warning message. */
            xil_printf("ID is INVALID! Key blob is NOT safe for use!\r\n\r\n");
         }
      }

   }/* end: if (read_ok) */
}


/**
 * This function stores a file name into the file_name array.
 *
 * \param[in] max_chars The maximum number of characters used in the file name.
 * \param[out] dest The storage array for the file name.
 */
void
GetFileName(u8 max_chars, u8 dest[])
{
   /* Stores the number of characters received. */
   u8 char_cnt = 0u;

   /* Stores the current character read in from the buffer. */
   u8 current_char = 0u;
   
   /* Keep reading in characters until the max number of characters are read or
    * return is pressed. */
   while (char_cnt < max_chars)
   {
      /* Store the current character. */
      current_char = get_uart_char();
      
      /* Store the current character if it is not return. */
      if (current_char != '\r')
      {
         /* Store the current character and increment the array pointer. */
         dest[char_cnt++] = current_char;

         /* Echo the current character. */
         xil_printf("%c", current_char);
      }

      /* Otherwise, return was received. Exit out early from the loop. */
      else
      {
         /* Set the character count to the max to exit out early. */
         char_cnt = max_chars;
      }

   }/* end: while (char_cnt < max_chars) */

}/* end: u8 GetFileName */


/**
 * This function tries to read or write the passed in file name to or from the 
 * SD card.
 *
 * \param file The name of the file that needs to get opened.
 * \param access The type of access required.
 *
 * \return bool \ref True if the file was read or written. False otherwise.
 *
 * \note Pass in \ref FA_CREATE_NEW when opening a new file for writing and use
 *       \ref FA_OPEN_EXISTING when opening a file for reading.
 */
bool
OpenSdFile(char* file, u8 access)
{
   /* Stores a FAT file system object. */
   FATFS fatfs;

   /* File object. */
   FIL fil;

   /* Point to the path on the SD card. */
   TCHAR* path = "0:/";

   /* Stores the result of each stage. Either pass, true, or fail, false. */
   FRESULT result = FR_OK;

   /* Keeps track of the current state of the state machine. */
   SD_STATE_MACHINE state = SD_MOUNT;

   /* Number of bytes written. */
   u32 bytes_written = 0u;

   /* Indicates whether or not the data was read or written. */
   bool complete = false;


   /* Run the SD card write state machine. */
   while ((result == FR_OK) && (state < SD_STATES))
   {
      /* Execute the current state. */
      switch (state)
      {

         /* Mount the SD card. */
      case SD_MOUNT:

         /* Initialize the device. 1 => mount immediately. */
         result = f_mount(&fatfs, path, 1);

         /* If the drive mounted. */
         if (result == FR_OK)
         {
            /* Open the file for writing. */
            state = SD_OPEN_FILE;
         }

         /* Otherwise, mounting failed. So end the state machine. */
         else
         {
            /* Print an error message. */
            xil_printf("\n\r SD Card Mount Failure!");

            /* Exit the state machine. */
            state = SD_STATES;
         }

         break;

      /* Open the file for writing. */
      case SD_OPEN_FILE:

         /* Try to open a new file with read and write access. */
         result = f_open(&fil, (char*)file, access | FA_WRITE | FA_READ);

         /* If the file is open. */
         if (result == FR_OK)
         {
            /* Continue to the next state. */
            state = SD_FILE_BEGIN;
         }

         /* Otherwise, the file could not be open. */
         else
         {
            /* Print an error message. */
            xil_printf("\r\nError opening file!!! %d\r\n\r\n", result);

            /* Exit out of the state machine. */
            state = SD_STATES;
         }

         break;


         /* Point to the beginning of the file. */
      case SD_FILE_BEGIN:

         /* Try to point to the beginning of the file. */
         result = f_lseek(&fil, 0u);

         /* The file is pointing to the beginning. */
         if (result == FR_OK)
         {
            /* If the key needs to be written then do so. */
            if (access == FA_CREATE_NEW)
            {
               /* Write the data to the file. */
               state = SD_WRITE;
            }

            /* Otherwise, read in the file contents. */
            else
            {
               /* Read the data from the file. */
               state = SD_READ;
            }

         }/* end: if (result == FR_OK) */

         /* Otherwise, an error occurred when pointing to the file. */
         else
         {
            /* Print an error message. */
            xil_printf("\r\nFile seek error!!! %d\r\n\r\n", result);

            /* Exit out of the state machine. */
            state = SD_STATES;
         }

         break;

         /* Write the data to the SD card. */
      case SD_WRITE:

         /* Try to write the data to the file. */
         result = f_write(&fil, (const void*)encrypted_data,
                          (KEY_BLOB_SIZE + PADDING),
                          &bytes_written);

         /* If the data was written, let the user know. */
         if (result == FR_OK)
         {
            /* Data written message. */
            xil_printf("\r\nKey successfully written to the SD card!");
            /*xil_printf(" Bytes Written: %d", bytes_written);*/
            xil_printf("\r\n\r\n\r\n");

            /* Close the SD card. */
            state = SD_CLOSE;
         }

         /* Otherwise, the data was not written. */
         else
         {
            /* Data write fail. */
            xil_printf("\r\nData write failure!!! %d\r\n\r\n", result);

            /* Exit out of the state machine. */
            state = SD_STATES;
         }

         break;


         /* Read the data from the SD card. */
      case SD_READ:

         result = f_read(&fil, (void*)encrypted_data,
                         (KEY_BLOB_SIZE + PADDING),
                         &bytes_written);

         /* If the data was written, let the user know. */
         if (result == FR_OK)
         {
            /* Data written message. */
            xil_printf("\r\n\r\nEncrypted key successfully read from the ");
            xil_printf("SD card.\r\n\r\n");

            /* Close the SD card. */
            state = SD_CLOSE;
         }

         /* Otherwise, the data was not read. */
         else
         {
            /* Data write fail. */
            xil_printf("\r\nData read failure!!! %d\r\n\r\n", result);

            /* Exit out of the state machine. */
            state = SD_STATES;
         }

         break;


         /* Close the SD card. */
      case SD_CLOSE:

         /* Try to close the file. */
         result = f_close(&fil);

         /* Only report an error if the SD card could not be closed. */
         if (result != FR_OK)
         {
            /* Print an error for the user. */
            xil_printf("\r\nCould not close SD card!!! %d\r\n\r\n", result);
         }

         /* Exit the state machine. */
         state = SD_STATES;

         break;


         /* Should never get here. */
      default:

         /* Exit out of the state machine early and indicate a failure. */
         state = SD_STATES;
         result = FR_OK - 1u;

         break;

      }/* end: switch (state) */

   }/* end: while ((result == FR_OK) && (state < SD_WRITE_STATES)) */

   /* Return the result of the state machine. */
   if (result == FR_OK)
   {
      /* Indicate the read or write is complete. */
      complete = true;
   }

   /* Return the read/write status. */
   return complete;

}/* end: bool OpenSdFile */


/**
 * This function maps the 8-bit user ID to the correct user eFUSE bit and
 * indicates whether or not the user eFUSE bit is set.
 *
 * \param id The 8-bit user ID read from the encrypted blob.
 *
 * \return bool True if the ID <i>is</i> valid for use. Otherwise, false.
 */
bool
ValidateId(u8 id)
{
   /* Indicates whether or not the ID is valid for use. */
   bool valid = false;

   /* Indicates which user eFUSE to search. */
   u8 fuse_num = 0u;

   /* This stores the fuse read from the device. */
   u32 efuse_id = 0xFFFFFF00u;

   /* This stores the bit to check in the user eFUSE. */
   u32 check_bit = BE_BIT0;


   /* Point to the correct user eFUSE. */
   fuse_num = id / BITS_IN_USER_EFUSE;

   /* Calculate the bit to check. */
   check_bit <<= (id % BITS_IN_USER_EFUSE);
    
   /* If no fuse set simulation is required. */
   if (id < SIMULATION_ID)
   {
      /* Read and store the user programmed eFUSES. */
      XilSKey_ZynqMp_EfusePs_ReadUserFuse(&efuse_id, fuse_num,
    		  XSK_EFUSEPS_READ_FROM_CACHE);

      /* Display the user eFUSE number and hex value to the user. */
      xil_printf("user eFUSE %d: 0x%08X\r\n", fuse_num, efuse_id);

      /* Check if the bit cleared. */
      if ((check_bit & efuse_id) == 0u)
      {
         /* Indicate the ID is valid for use. */
         valid = true;
      }

   }/* end: if (id < SIMULATION_ID) */

   /* Otherwise, simulate the last fuse is blown. */
   else
   {
      /* Display the user eFUSE number and hex value to the user. */
       xil_printf("user eFUSE 7 simulation: 0x80000000\r\n");
   }

   /* Return whether or not the ID is valid for use. */
   return valid;

}/* end: bool ValidateId */
