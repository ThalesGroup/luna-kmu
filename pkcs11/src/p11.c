/****************************************************************************\
*
* This file is part of the "Luna KMU" tool.
*
* The "KMU" tool is provided under the MIT license (see the
* following Web site for further details: https://mit-license.org/ ).
*
* Author: Sebastien Chapellier
*
* Copyright © 2023-2024 Thales Group
*
\****************************************************************************/

#define _PKCS_11_C

#ifdef OS_WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "p11.h"
#include "str.h"
#include "p11util.h"
#include "asn1.h"
#include "pkcs8.h"


#ifdef _WIN32
HINSTANCE   LibHandle = NULL;
#else
void* LibHandle = NULL;
#endif

const char p11_libvar[] = "ChrystokiConfigurationPath";
#ifdef _WIN32
#ifdef _KMU_DEBUG
const char p11_luna_library[] = "cklog201.dll";
#else
const char p11_luna_library[] = "cryptoki.dll";
#endif
const char p11_entension[] = ".dll";
#else
#ifdef _KMU_DEBUG
const char p11_luna_library[] = "libcklog2.so";
#else
const char p11_luna_library[] = "libCryptoki2_64.so";
#endif
const char p11_entension[] = ".so";
#endif

CK_SESSION_HANDLE hSession;

//CK_SLOT_ID  ckSlot;
CK_CHAR        LibPath[4096];

// Temp buffer 
#define MAX_COMPONENT_SIZE          1024 // max RSA 8k with ASN1 TLV
#define MAX_COMPONENT_PQC_SIZE      4096 // max RSA 8k with ASN1 TLV
#define MAX_CERTIFICATE_SIZE        10240
#define TEMP_BUFFER_SIZE            (2*MAX_CERTIFICATE_SIZE)
#define TEMP_BUFFER_OFFSET_CMP_1    0
#define TEMP_BUFFER_OFFSET_CMP_2    TEMP_BUFFER_OFFSET_CMP_1 + MAX_COMPONENT_SIZE
#define TEMP_BUFFER_OFFSET_CMP_3    TEMP_BUFFER_OFFSET_CMP_2 + MAX_COMPONENT_SIZE
#define TEMP_BUFFER_OFFSET_CMP_4    TEMP_BUFFER_OFFSET_CMP_3 + MAX_COMPONENT_SIZE

#define TEMP_BUFFER_OFFSET_MODULUS  TEMP_BUFFER_OFFSET_CMP_1
#define TEMP_BUFFER_OFFSET_PUBEXP   TEMP_BUFFER_OFFSET_CMP_2

#define TEMP_BUFFER_OFFSET_PRIME    TEMP_BUFFER_OFFSET_CMP_1
#define TEMP_BUFFER_OFFSET_BASE     TEMP_BUFFER_OFFSET_CMP_2
#define TEMP_BUFFER_OFFSET_SUBPRIME TEMP_BUFFER_OFFSET_CMP_3
#define TEMP_BUFFER_OFFSET_PUBKEY   TEMP_BUFFER_OFFSET_CMP_4

#define TEMP_BUFFER_OFFSET_ECPUBKEY TEMP_BUFFER_OFFSET_CMP_1
#define TEMP_BUFFER_OFFSET_EC_OID   TEMP_BUFFER_OFFSET_CMP_2

#define TEMP_BUFFER_OFFSET_CERT_1    0
#define TEMP_BUFFER_OFFSET_CERT_2    MAX_CERTIFICATE_SIZE

#define TEMP_BUFFER_OFFSET_MLDSA_PARAM       0
#define TEMP_BUFFER_OFFSET_MLDSA_PK_INFO     4
#define TEMP_BUFFER_OFFSET_MLDSA_VALUE       (TEMP_BUFFER_OFFSET_MLDSA_PK_INFO + MAX_COMPONENT_PQC_SIZE)

#define TEMP_BUFFER_OFFSET_MLKEM_PARAM       0
#define TEMP_BUFFER_OFFSET_MLKEM_PK_INFO     4
#define TEMP_BUFFER_OFFSET_MLKEM_VALUE       (TEMP_BUFFER_OFFSET_MLKEM_PK_INFO + MAX_COMPONENT_PQC_SIZE)

#define TEMP_BUFFER_OFFSET_HSS_PARAM         0

CK_CHAR           pTempBuffer[TEMP_BUFFER_SIZE];

CK_SLOT_ID_PTR pSlotList = NULL;
CK_ULONG uSlotCount = 0;
CK_BBOOL bIsLoginPasswordRequired;
CK_BBOOL bIsAlreadyConnected;

CK_FUNCTION_LIST* P11Functions;
CK_SFNT_CA_FUNCTION_LIST* SfntFunctions;


/*
    FUNCTION:        CK_BBOOL P11_GetLibrary()
*/
void P11_Init()
{
   P11Functions = NULL;
   SfntFunctions = NULL;
   LibHandle = NULL;
   hSession = 0;
   pSlotList = NULL;
   uSlotCount;
   bIsLoginPasswordRequired = CK_TRUE;
   bIsAlreadyConnected = CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_LoadLibrary()
*/
CK_BBOOL P11_LoadLibrary()
{
   do
   {
      P11Functions = NULL;
      SfntFunctions = NULL;
      LibHandle = NULL;
      hSession = 0;

      if (P11_LoadFunctions() == CK_FALSE)
      {
         printf("Failed to load PKCS11 library!\n");
         break;
      }

      if (P11_LoadSfntExtensionFunctions() == CK_FALSE)
      {
         printf("Failed to load SafeNet extension functions!\n");
         break;
      }

      return CK_TRUE;


   } while (FALSE);


   return CK_FALSE;
}

/*
    FUNCTION:        void P11_Terminate()
*/
void P11_Terminate()
{
#ifdef _KMU_DEBUG
   printf("DEBUG : before C_Logout\n");
#endif

   // CLose P11 session
   P11_Logout();

   // call C_Finalize
   if (P11Functions != NULL)
   {
      P11Functions->C_Finalize(NULL);
   }


#ifdef _KMU_DEBUG
   printf("DEBUG : before FreeLibrary\n");
   //printf("DEBUG : Handle %i\n", LibHandle);
#endif
   if (LibHandle != NULL)
   {
#ifdef _KMU_DEBUG
      printf("DEBUG : C_Finalize\n");
#endif


#ifdef OS_WIN32
      FreeLibrary(LibHandle);
#ifdef _KMU_DEBUG
      printf("DEBUG : FreeLibrary\n");
#endif

#else
      dlclose(LibHandle);
#endif
      LibHandle = NULL;
      P11Functions = NULL;
      SfntFunctions = NULL;
   }
}

/*
    FUNCTION:        CK_BBOOL P11_GetLibrary()
*/
CK_BBOOL P11_GetLibrary()
{
   CK_BBOOL myRC = CK_FALSE;
   CK_BBOOL bConcatenate = CK_TRUE;
   char* pPath = NULL;
   CK_ULONG    uLengh;

   // gen ChrystokiConfigurationPath path
   pPath = getenv(p11_libvar);

#ifndef OS_WIN32
   /* Linux Luna client uses /etc/Chrystoki.conf. If the env var is unset,
      dlopen("libCryptoki2_64.so") is enough when the .so is on the default path. */
   if ((pPath == NULL) || (pPath[0] == 0))
   {
      memset(LibPath, 0, sizeof(LibPath));
      strcpy(LibPath, p11_luna_library);
      return CK_TRUE;
   }
#else
   if (pPath == NULL)
   {
      printf("Failed to get %s\n", p11_libvar);
      printf("Please specify an environment variable named \"%s\" that points to the full path of the pkcs11 library.\n", p11_libvar);
      
      printf("\t- if environment variable specifies a path, kmu appends \"%s\" to the environment variable (Thales luna HSM)\n", p11_luna_library);
      printf("\t- otherwise specify environment variable containing full path of pkcs11 library.(ie c:\\pkcs11tool\\pkcs11.dll) ");

      return CK_FALSE;
   }
#endif

   // copy string to LibPath
   memset(LibPath, 0, sizeof(LibPath));
   strcpy(LibPath, pPath);

   uLengh = (CK_ULONG)strlen(LibPath);

   do
   {

#ifdef OS_WIN32
      // check if the path in the env variable include "\" or not in the last character or contains ".dll" as last characters 
      if (uLengh != 0)
      {
         CK_ULONG    uLenghExtenson = (CK_ULONG)strlen(p11_entension);
         // check if last 4 bytes is .dll
         if (uLengh >= uLenghExtenson)
         {
            if (strcmp(&LibPath[uLengh - uLenghExtenson], p11_entension) == 0)
            {
               // if .dll, take the env variable as it is
               bConcatenate = CK_FALSE;
               break;
            }
            else
            {
               bConcatenate = CK_TRUE;
            }
         }

         // check if \ in last character
         uLengh--;
         if (LibPath[uLengh] != strBackSlashString[0])
         {
            // add "\"
            strcat(&LibPath[0], (CK_CHAR_PTR)strBackSlashString);
         }
      }
      else
      {
         // if path is empty, add "\"
         strcat(&LibPath[0], (CK_CHAR_PTR)strBackSlashString);
      }
#else
      if (uLengh != 0)
      {
         CK_ULONG uLenghExtension = (CK_ULONG)strlen(p11_entension);
         if (uLengh >= uLenghExtension)
         {
            if (strcmp(&LibPath[uLengh - uLenghExtension], p11_entension) == 0)
            {
               bConcatenate = CK_FALSE;
               break;
            }
         }
         if (LibPath[uLengh - 1] != '/')
         {
            strcat(LibPath, "/");
         }
      }
#endif

   } while (FALSE);

   if (bConcatenate == CK_TRUE)
   {
      // concatenate path with dll
      pPath = strcat(LibPath, p11_luna_library);
   }

   myRC = CK_TRUE;

#ifdef _KMU_DEBUG
   printf("%s", pPath);
#endif

   return myRC;
}

/*
    FUNCTION:        CK_BBOOL P11_LoadFunctions()
*/
CK_BBOOL P11_LoadFunctions()
{
   CK_C_GetFunctionList C_GetFunctionList = NULL;
   CK_RV rv = CKR_TOKEN_NOT_PRESENT;

   do
   {
      if (P11_GetLibrary() == CK_FALSE)
         break;

#ifdef OS_WIN32


      LibHandle = LoadLibrary(LibPath);

#ifdef _KMU_DEBUG
      //printf("Handle %i\n", LibHandle);
#endif

      //  LibHandle = LoadLibrary(L"C:\\lunaclient\\cryptoki.dll");
      if (LibHandle)
      {
         C_GetFunctionList = (CK_C_GetFunctionList)GetProcAddress(LibHandle, "C_GetFunctionList");
      }
      else
      {
         DWORD err = GetLastError();
         char buffer[256];
         memset(buffer, 0, sizeof(buffer));

         FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM,
            NULL,
            err,
            0,
            buffer,
            sizeof(buffer) - 1,
            NULL
         );
         printf("LoadLibrary failed: Err: 0x%X, Str: %s\n", err, buffer);
         break;
      }
#else
      LibHandle = dlopen(LibPath, RTLD_NOW);
      if (LibHandle)
      {
         C_GetFunctionList = (CK_C_GetFunctionList)dlsym(LibHandle, "C_GetFunctionList");
      }
      else
      {
         printf("dlopen failed: %s\n", dlerror());
         break;
      }
#endif

      if (!LibHandle)
      {
         printf("failed to load %s\n", LibPath);
      }

      if (C_GetFunctionList)
      {
         rv = C_GetFunctionList(&P11Functions);
      }

      if (P11Functions)
      {
         rv = P11Functions->C_Initialize(NULL_PTR);
      }

      if (rv == CKR_OK)
      {
         return CK_TRUE;
      }

   } while (FALSE);

   return CK_FALSE;
}


/*
    FUNCTION:        CK_BBOOL LoadSfntExtensionFunctions()
*/
CK_BBOOL P11_LoadSfntExtensionFunctions()
{
   CK_BBOOL myRC = CK_FALSE;
   CK_CA_GetFunctionList CA_GetFunctionList = NULL;
   CK_RV rv = CKR_TOKEN_NOT_PRESENT;
   int iErr = -1;

   do
   {

#ifdef OS_WIN32
      CA_GetFunctionList = (CK_CA_GetFunctionList)GetProcAddress(LibHandle, "CA_GetFunctionList");
#else
      CA_GetFunctionList = (CK_CA_GetFunctionList)dlsym(LibHandle, "CA_GetFunctionList");
#endif

      if (CA_GetFunctionList)
      {
         rv = CA_GetFunctionList(&SfntFunctions);
      }

      if (SfntFunctions)
      {
         return CK_TRUE;
      }
   } while (FALSE);

   return CK_FALSE;
}

static void P11_CopyTokenField(CK_CHAR_PTR dest, CK_ULONG destMax, const CK_UTF8CHAR* src, CK_ULONG srcLen)
{
   CK_ULONG nCopy;
   CK_ULONG nEnd;

   if ((dest == NULL) || (destMax == 0))
   {
      return;
   }

   memset(dest, 0, destMax);
   nCopy = srcLen;
   if (nCopy >= destMax)
   {
      nCopy = destMax - 1;
   }
   if ((src != NULL) && (nCopy > 0))
   {
      memcpy(dest, src, nCopy);
   }

   nEnd = 0;
   while ((nEnd < destMax) && (dest[nEnd] != 0))
   {
      nEnd++;
   }
   while ((nEnd > 0) && (dest[nEnd - 1] == 0x20))
   {
      nEnd--;
      dest[nEnd] = 0;
   }
}

static int P11_CharLower(int c)
{
   if ((c >= 'A') && (c <= 'Z'))
   {
      return c - 'A' + 'a';
   }
   return c;
}

static CK_BBOOL P11_ContainsI(const char* hay, const char* needle)
{
   size_t iLoop;
   size_t iNeedle;

   if ((hay == NULL) || (needle == NULL) || (needle[0] == 0))
   {
      return CK_FALSE;
   }

   for (iLoop = 0; hay[iLoop] != 0; iLoop++)
   {
      for (iNeedle = 0; needle[iNeedle] != 0; iNeedle++)
      {
         if (hay[iLoop + iNeedle] == 0)
         {
            return CK_FALSE;
         }
         if (P11_CharLower((unsigned char)hay[iLoop + iNeedle]) != P11_CharLower((unsigned char)needle[iNeedle]))
         {
            break;
         }
      }
      if (needle[iNeedle] == 0)
      {
         return CK_TRUE;
      }
   }
   return CK_FALSE;
}

static void P11_FormatVersion3(CK_CHAR_PTR dest, CK_ULONG destMax, CK_ULONG major, CK_ULONG minor, CK_ULONG subminor)
{
   if ((dest == NULL) || (destMax == 0))
   {
      return;
   }
#ifdef OS_WIN32
   _snprintf((char*)dest, destMax - 1, "%lu.%lu.%lu", (unsigned long)major, (unsigned long)minor, (unsigned long)subminor);
#else
   snprintf((char*)dest, destMax, "%lu.%lu.%lu", (unsigned long)major, (unsigned long)minor, (unsigned long)subminor);
#endif
   dest[destMax - 1] = 0;
}

static void P11_SoftwareFromModel(const CK_CHAR* model, CK_CHAR_PTR dest, CK_ULONG destMax)
{
   const char* pEnd;
   const char* pTok;
   CK_ULONG nLen;
   CK_BBOOL bDigit = CK_FALSE;
   CK_BBOOL bDot = CK_FALSE;
   const char* pScan;

   if ((dest == NULL) || (destMax == 0))
   {
      return;
   }
   dest[0] = 0;
   if ((model == NULL) || (model[0] == 0))
   {
      return;
   }

   pEnd = (const char*)model + strlen((const char*)model);
   while ((pEnd > (const char*)model) && (pEnd[-1] == ' '))
   {
      pEnd--;
   }
   pTok = pEnd;
   while ((pTok > (const char*)model) && (pTok[-1] != ' '))
   {
      pTok--;
   }
   if (pTok == (const char*)model)
   {
      return;
   }

   for (pScan = pTok; pScan < pEnd; pScan++)
   {
      if ((*pScan >= '0') && (*pScan <= '9'))
      {
         bDigit = CK_TRUE;
      }
      else if (*pScan == '.')
      {
         bDot = CK_TRUE;
      }
      else
      {
         return;
      }
   }
   if ((bDigit == CK_FALSE) || (bDot == CK_FALSE))
   {
      return;
   }

   nLen = (CK_ULONG)(pEnd - pTok);
   if (nLen >= destMax)
   {
      nLen = destMax - 1;
   }
   memcpy(dest, pTok, nLen);
   dest[nLen] = 0;
}

/*
    FUNCTION:        void P11_GetSlotIdentity(...)
*/
void P11_GetSlotIdentity(CK_SLOT_ID slotId, const CK_TOKEN_INFO* pTok,
                         CK_CHAR_PTR model, CK_ULONG modelMax,
                         CK_CHAR_PTR firmware, CK_ULONG firmwareMax,
                         CK_CHAR_PTR software, CK_ULONG softwareMax,
                         CK_CHAR_PTR serial, CK_ULONG serialMax)
{
   CK_RV retCode;
   CK_ULONG fwMajor = 0;
   CK_ULONG fwMinor = 0;
   CK_ULONG fwSub = 0;

   if (model != NULL && modelMax > 0)
   {
      model[0] = 0;
   }
   if (firmware != NULL && firmwareMax > 0)
   {
      firmware[0] = 0;
   }
   if (software != NULL && softwareMax > 0)
   {
      software[0] = 0;
   }
   if (serial != NULL && serialMax > 0)
   {
      serial[0] = 0;
   }
   if (pTok == NULL)
   {
      return;
   }

   P11_CopyTokenField(model, modelMax, pTok->model, sizeof(pTok->model));
   P11_CopyTokenField(serial, serialMax, pTok->serialNumber, sizeof(pTok->serialNumber));

   if ((SfntFunctions != NULL) && (SfntFunctions->CA_GetFirmwareVersion != NULL))
   {
      retCode = SfntFunctions->CA_GetFirmwareVersion(slotId, &fwMajor, &fwMinor, &fwSub);
      if (retCode == CKR_OK)
      {
         P11_FormatVersion3(firmware, firmwareMax, fwMajor, fwMinor, fwSub);
      }
   }
   if ((firmware != NULL) && (firmwareMax > 0) && (firmware[0] == 0))
   {
#ifdef OS_WIN32
      _snprintf((char*)firmware, firmwareMax - 1, "%u.%u",
         (unsigned int)pTok->firmwareVersion.major, (unsigned int)pTok->firmwareVersion.minor);
#else
      snprintf((char*)firmware, firmwareMax, "%u.%u",
         (unsigned int)pTok->firmwareVersion.major, (unsigned int)pTok->firmwareVersion.minor);
#endif
      firmware[firmwareMax - 1] = 0;
   }

   /* DPoD / Cryptovisor has no appliance software version. */
   if (P11_ContainsI((const char*)model, "cryptovisor") == CK_TRUE)
   {
      if ((software != NULL) && (softwareMax > 0))
      {
#ifdef OS_WIN32
         _snprintf((char*)software, softwareMax - 1, "DPoD");
#else
         snprintf((char*)software, softwareMax, "DPoD");
#endif
         software[softwareMax - 1] = 0;
      }
   }
   else
   {
      P11_SoftwareFromModel(model, software, softwareMax);
   }
}

typedef struct
{
   CK_SLOT_ID slotId;
   CK_CHAR    label[33];
   CK_CHAR    model[P11_SLOT_MODEL_MAX + 1];
   CK_CHAR    firmware[P11_SLOT_VERSION_MAX];
   CK_CHAR    software[P11_SLOT_VERSION_MAX];
   CK_CHAR    serial[P11_SLOT_SERIAL_MAX + 1];
} P11_SLOT_LIST_ROW;

static unsigned P11_Wider(unsigned current, const char* text)
{
   unsigned nLen;

   if (text == NULL)
   {
      return current;
   }
   nLen = (unsigned)strlen(text);
   return (nLen > current) ? nLen : current;
}

static unsigned P11_UlongWidth(unsigned long value)
{
   unsigned nLen = 1;

   while (value >= 10UL)
   {
      value /= 10UL;
      nLen++;
   }
   return nLen;
}

/*
    FUNCTION:        CK_SLOT_ID P11_ListStot()
*/
CK_LONG P11_ListStot()
{
   CK_RV retCode = CKR_OK;
   CK_ULONG ulLoop;
   CK_TOKEN_INFO sTokenInfo = { 0 };
   P11_SLOT_LIST_ROW* pRows = NULL;
   unsigned wSlot = 4;
   unsigned wLabel = 5;
   unsigned wModel = 5;
   unsigned wFirmware = 8;
   unsigned wSoftware = 8;
   unsigned wSerial = 6;
   char szSlot[16];

   do
   {
      if (P11Functions == NULL)
      {
         break;
      }

      // Get slot list number
      retCode = P11Functions->C_GetSlotList(CK_TRUE, NULL, &uSlotCount);
      if (retCode != CKR_OK)
         break;

      if (uSlotCount == 0)
         break;

      // alloc buffer in memory of the size of the slot count
      pSlotList = (CK_SLOT_ID_PTR)calloc(uSlotCount, sizeof(CK_SLOT_ID));
      if (pSlotList == NULL)
         break;

      // get the slot list
      retCode = P11Functions->C_GetSlotList(CK_TRUE, pSlotList, &uSlotCount);
      if (retCode != CKR_OK)
         break;

      pRows = (P11_SLOT_LIST_ROW*)calloc(uSlotCount, sizeof(P11_SLOT_LIST_ROW));
      if (pRows == NULL)
         break;

      for (ulLoop = 0; ulLoop < uSlotCount; ulLoop++)
      {
         pRows[ulLoop].slotId = pSlotList[ulLoop];
         memset(&sTokenInfo, 0, sizeof(sTokenInfo));
         retCode = P11Functions->C_GetTokenInfo(pSlotList[ulLoop], &sTokenInfo);
         if (retCode != CKR_OK)
         {
            continue;
         }
         P11_CopyTokenField(pRows[ulLoop].label, sizeof(pRows[ulLoop].label),
            sTokenInfo.label, sizeof(sTokenInfo.label));
         P11_GetSlotIdentity(pSlotList[ulLoop], &sTokenInfo,
            pRows[ulLoop].model, sizeof(pRows[ulLoop].model),
            pRows[ulLoop].firmware, sizeof(pRows[ulLoop].firmware),
            pRows[ulLoop].software, sizeof(pRows[ulLoop].software),
            pRows[ulLoop].serial, sizeof(pRows[ulLoop].serial));

         {
            unsigned wId = P11_UlongWidth((unsigned long)pRows[ulLoop].slotId);
            if (wId > wSlot)
            {
               wSlot = wId;
            }
         }
         wLabel = P11_Wider(wLabel, (const char*)pRows[ulLoop].label);
         wModel = P11_Wider(wModel, (const char*)pRows[ulLoop].model);
         wFirmware = P11_Wider(wFirmware, (const char*)pRows[ulLoop].firmware);
         wSoftware = P11_Wider(wSoftware, (const char*)pRows[ulLoop].software);
         wSerial = P11_Wider(wSerial, (const char*)pRows[ulLoop].serial);
      }

      printf("Slot list :\n");
      printf("%-*s  %-*s  %-*s  %-*s  %-*s  %-*s\n",
         (int)wSlot, "Slot",
         (int)wLabel, "Label",
         (int)wModel, "Model",
         (int)wFirmware, "Firmware",
         (int)wSoftware, "Software",
         (int)wSerial, "Serial");

      for (ulLoop = 0; ulLoop < uSlotCount; ulLoop++)
      {
         memset(szSlot, 0, sizeof(szSlot));
#ifdef OS_WIN32
         _snprintf(szSlot, sizeof(szSlot) - 1, "%lu", (unsigned long)pRows[ulLoop].slotId);
#else
         snprintf(szSlot, sizeof(szSlot), "%lu", (unsigned long)pRows[ulLoop].slotId);
#endif
         printf("%-*s  %-*s  %-*s  %-*s  %-*s  %-*s\n",
            (int)wSlot, szSlot,
            (int)wLabel, (const char*)pRows[ulLoop].label,
            (int)wModel, (const char*)pRows[ulLoop].model,
            (int)wFirmware, (const char*)pRows[ulLoop].firmware,
            (int)wSoftware, (const char*)pRows[ulLoop].software,
            (int)wSerial, (const char*)pRows[ulLoop].serial);
      }

   } while (FALSE);

   if (pRows != NULL)
   {
      free(pRows);
   }

   return uSlotCount;
}

/*
    FUNCTION:        CK_RV P11_SelectStot()
*/
CK_SLOT_ID P11_SelectStot(CK_SLOT_ID u32_SlotList)
{
   // CK_SLOT_ID pSlotList[10] = {0};
   CK_RV retCode = CKR_OK;
   unsigned char bloop;
   CK_TOKEN_INFO sTokenInfo = { 0 };
   CK_SLOT_INFO sSlotInfo = { 0 };
   CK_BBOOL bFound = CK_FALSE;
   CK_SLOT_ID u32_SlotID = CK_NULL_ELEMENT;
   /*
   CK_MECHANISM_TYPE_PTR pMechanismList;
   CK_MECHANISM_INFO info;
   */

   do
   {

      if(pSlotList == NULL)
      { 
         retCode = P11Functions->C_GetSlotList(CK_TRUE, NULL, &uSlotCount);
         if (retCode != CKR_OK)
            break;

         if (uSlotCount == 0)
            break;

         pSlotList = (CK_SLOT_ID_PTR)calloc(uSlotCount, sizeof(CK_SLOT_ID));
         if (pSlotList == NULL)
            break;

         retCode = P11Functions->C_GetSlotList(CK_TRUE, pSlotList, &uSlotCount);
         if (retCode != CKR_OK)
            break;

      }
      /*
      retCode = P11Functions->C_GetMechanismList(u32_SlotID, NULL_PTR, &uSlotCount);

      pMechanismList = (CK_MECHANISM_TYPE_PTR)malloc(uSlotCount * sizeof(CK_MECHANISM_TYPE));

      retCode = P11Functions->C_GetMechanismList(u32_SlotID, pMechanismList, &uSlotCount);
      
      retCode = P11Functions->C_GetMechanismInfo(u32_SlotID, CKM_SHA3_256, &info);
      */
      
      if (u32_SlotList == SLOT_MODE_LIST)
      {
         printf("Slot list : \n");
      }
      CK_SLOT_ID_PTR pList = pSlotList;
      // Loop all token info slot
      for (bloop = 0; bloop < uSlotCount; bloop++)
      {
         if (u32_SlotList == *pList)
         {
            // get token info
            retCode = P11Functions->C_GetTokenInfo(pList[0], &sTokenInfo);
            // struncate string
            str_TruncateString(sTokenInfo.label, sizeof(sTokenInfo.label));

            // check if the slot password is required
            if ((sTokenInfo.flags & CKF_PROTECTED_AUTHENTICATION_PATH) == CKF_PROTECTED_AUTHENTICATION_PATH)
            {
               bIsLoginPasswordRequired = CK_FALSE;
            }
            else
            {
               bIsLoginPasswordRequired = CK_TRUE;
            }
/*
            if (SfntFunctions->CA_GetHSMPolicySetting(u32_SlotList,12, &u32_SlotID) == CK_FALSE)
            { 
               if (u32_SlotID == 0)
               {
                  printf("HSM FIPS MODE Enabled ... \n");
               }
               else
               {
                  printf("HSM FIPS MODE Disabled ... \n");
               }
            }

            
            if(SfntFunctions->CA_GetContainerPolicySetting(u32_SlotList, u32_SlotList, 43, &u32_SlotID) == CK_FALSE)
            {
               if (u32_SlotID == 0)
               {
                  printf("Partition FIPS MODE Enabled ... \n");
               }
               else
               {
                  printf("Partition FIPS MODE Disabled ... \n");
               }
            }

            printf("\n");
*/
            printf("Authentication with slot [%X] : %s ... ", pList[0], sTokenInfo.label);

            
            u32_SlotID = u32_SlotList;
            bFound = CK_TRUE;
            break;
         }

         pList++;
      }


   } while (FALSE);


   if (bFound == CK_FALSE)
   {
      printf("Slot not found : %i\n", u32_SlotList);
   }

   if (pSlotList)
   {
      free(pSlotList);
      pSlotList = NULL;
   }
   return u32_SlotID;
}

/*
    FUNCTION:        CK_BBOOL p11_GetSlotInfo(CK_SLOT_ID u32_SlotID, CK_SLOT_INFO * slotInfo)
*/
CK_BBOOL p11_GetSlotInfo(CK_SLOT_ID u32_SlotID, CK_SLOT_INFO * slotInfo)
{
   CK_RV retCode = CKR_GENERAL_ERROR;

   // get slot info
   retCode = P11Functions->C_GetSlotInfo(u32_SlotID, slotInfo);

   // if call OK, return CK_TRUE
   if (retCode == CKR_OK)
   {
      return CK_TRUE;
   }

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL p11_GetMecanismInfo(CK_MECHANISM_TYPE sMech, CK_MECHANISM_INFO * info)
*/
CK_BBOOL p11_GetMecanismInfo(CK_SLOT_ID u32_SlotID, CK_MECHANISM_TYPE sMech, CK_MECHANISM_INFO* info)
{
   CK_RV retCode = CKR_SESSION_CLOSED;

   // get mecanism info
   retCode = P11Functions->C_GetMechanismInfo(u32_SlotID, sMech, info);

   // if call OK, return CK_TRUE
   if (retCode == CKR_OK)
   {
      return CK_TRUE;
   }

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_IsLoginPasswordRequired(void)
*/
CK_BBOOL P11_IsLoginPasswordRequired(void)
{
   return bIsLoginPasswordRequired;
}

/*
    FUNCTION:        CK_BBOOL P11_IsAlreadyConnected(void)
*/
CK_BBOOL P11_IsAlreadyConnected(void)
{
   return bIsAlreadyConnected;
}



/*
    FUNCTION:        CK_RV P11_OpenSession(CK_SLOT_ID ckSlot)
*/
CK_RV P11_OpenSession(CK_SLOT_ID ckSlot)
{
   CK_RV rv = CKR_TOKEN_NOT_PRESENT;
   CK_SESSION_INFO info = {0};

   bIsAlreadyConnected = CK_FALSE;

   if (hSession != CK_INVALID_HANDLE)
   {
      printf("Already loggin to a slot. Please logout first\n");
      return CK_FALSE;
   }

   // Open P11 Session
   rv = P11Functions->C_OpenSession(ckSlot, CKF_RW_SESSION | CKF_SERIAL_SESSION, NULL, NULL, &hSession);

   if (rv == CKR_OK)
   {
      // get session info to determine if it is already open
      rv = P11Functions->C_GetSessionInfo(hSession, &info);

      // If user already already open, don't authenticate.
      if (info.state == CKS_RW_USER_FUNCTIONS)
      {
         printf("Already connected by an external application such as salogin\n\n");
         bIsAlreadyConnected = CK_TRUE;
      }
      else if (info.state == CKS_RW_USER_FUNCTIONS)
      {
         printf("Already connected by an external application such as salogin\n\n");
         bIsAlreadyConnected = CK_TRUE;
      }

   }

   return rv;
}

/*
    FUNCTION:        CK_RV P11_Login(CK_SLOT_ID ckSlot, CK_CHAR_PTR sPassword, CK_BBOOL bISCryptoUser)
*/
CK_RV P11_Login(CK_SLOT_ID ckSlot, CK_CHAR_PTR sPassword, CK_BBOOL bISCryptoUser)
{
   CK_RV rv = CKR_TOKEN_NOT_PRESENT;
   CK_USER_TYPE      userType;

   // check if login with crypto user or crypto officer
   if (bISCryptoUser == CK_TRUE)
   {
      userType = CKU_CRYPTO_USER;
   }
   else
   {
      userType = CKU_USER;
   }
   
   // check if the password is NULL
   if (sPassword == NULL)
   {
      // login without password -> case where partition is protected by PED wihtout challenge
      rv = P11Functions->C_Login(hSession, userType, NULL, 0);
   }
   else
   {
      // P11 Login
      rv = P11Functions->C_Login(hSession, userType, sPassword, (CK_ULONG)strlen((char*)sPassword));

   }
   if (rv != CKR_OK)
   {
      P11_Logout();
      printf("\nC_Login error code : %s \n", P11Util_DisplayErrorName(rv));
   }
   else
   {
      printf("Success");

      if (bISCryptoUser == CK_TRUE)
      {
         printf(" -> Connected as Crypto User");
      }
      else
      {
         printf(" -> Connected as Crypto Officer");
      }

      printf("\n\n");
   }

   return rv;
}

/*
    FUNCTION:        CK_BBOOL P11_IsLoggedIn()
*/
CK_BBOOL P11_IsLoggedIn()
{
   // Check if handle is valid
   if (hSession == CK_INVALID_HANDLE)
   {
      // in case of invalid handle, return false
      return CK_FALSE;
   }
   // return true
   return CK_TRUE;
}

/*
    FUNCTION:        CK_RV P11_Logout()
*/
CK_RV P11_Logout()
{

   CK_RV rv = CKR_TOKEN_NOT_PRESENT;

   if (P11Functions != NULL)
   {
      // if already connected, no login performed, call logout breaks the session.
      if (bIsAlreadyConnected == CK_FALSE)
      {
         // Logout
         rv = P11Functions->C_Logout(hSession);
      }

      // Close session
      rv = P11Functions->C_CloseSession(hSession);

      // Clear handle
      hSession = CK_INVALID_HANDLE;
   }

   return rv;

}

/*
    FUNCTION:        CK_RV P11_FindAllObjects(CK_LONG uLimit)
*/
CK_BBOOL P11_FindAllObjects(CK_LONG uLimit)
{
   CK_ATTRIBUTE_PTR  pTemplate = NULL;
   CK_ULONG          usTemplateLen = 0;
   CK_RV             retCode = CKR_OK;
   CK_ULONG          usCount = 1;
   CK_ULONG          TotalObject = 0;
   CK_OBJECT_CLASS   ckclass = 0;
   CK_OBJECT_HANDLE  hAry[1] = { 0 };

   CK_ATTRIBUTE  sAttributeTemplate[] = {
      {CKA_CLASS, &ckclass, sizeof(CK_OBJECT_CLASS)},
      {CKA_LABEL, pTempBuffer, TEMP_BUFFER_SIZE},
   };

   // Search for all objects
   // TODO add filter on search
   retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

   // Loop while searching objects
   while ((retCode == CKR_OK) && (usCount == 1))
   {

      // get the list of objects
      retCode = P11Functions->C_FindObjects(hSession, hAry, 1, &usCount);

      // if error returned or not object returned, stop the loop
      if ((retCode != CKR_OK) || (usCount == 0))
      {
         break;
      }

      // increment TotalObject
      TotalObject++;

      // reinit template length
      pTempBuffer[0] = 0;
      sAttributeTemplate[0].usValueLen = sizeof(CK_OBJECT_CLASS);
      sAttributeTemplate[1].usValueLen = TEMP_BUFFER_SIZE;

      // Get object attribute (CLASS and Label)
      retCode = P11Functions->C_GetAttributeValue(hSession, hAry[0], &sAttributeTemplate[0], 2);

      if (retCode != CKR_OK)
      {
         break;
      }
      // print objects handle, class and label
      printf("handle=%u\t ", hAry[0]);
      printf("Class=%s\t", P11Util_DisplayClassName(ckclass));
      if (sAttributeTemplate[1].usValueLen < TEMP_BUFFER_SIZE)
      {
         pTempBuffer[sAttributeTemplate[1].usValueLen] = 0;
      }
      printf("Label=%s\n", pTempBuffer);

      // check if limit the number of objects to display
      if (uLimit != CK_NULL_ELEMENT)
      {
         // if reach max number of object, stop the loop
         if (TotalObject >= (CK_ULONG)uLimit)
         {
            break;
         }
      }

   }


   // in case of error, print the error
   if (retCode != CKR_OK)
   {
      printf("Search error : error code : %i\n", retCode);
      return CK_FALSE;
   }

   // print the number of objects found
   if (TotalObject != 0)
   {
      if (TotalObject == 1)
      {
         printf("\n %i object found\n", TotalObject);
      }
      else
      {
         printf("\n %i objects found\n", TotalObject);
      }

   }
   else
   {
      printf("\n no object found\n");
   }

   //close session
   P11Functions->C_FindObjectsFinal(hSession);

   return CK_TRUE;
}


/*
    FUNCTION:        CK_OBJECT_CLASS   P11_GetObjectClass(CK_OBJECT_HANDLE Handle)
*/
CK_BBOOL   P11_DeleteObject(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;

   do
   {

      // Get object attribute (CLASS and Label)
      retCode = P11Functions->C_DestroyObject(hSession, Handle);

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_DestroyObject error code : %s \n", P11Util_DisplayErrorName(retCode));
         //printf("Object with handle %i not found\n", Handle);
         break;
      }

      //printf("Object with handle %i deleted\n", Handle);
      // return true
      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_OBJECT_CLASS   P11_GetObjectClass(CK_OBJECT_HANDLE Handle)
*/
CK_OBJECT_CLASS   P11_GetObjectClass(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_OBJECT_CLASS      sClass = 0;
   CK_ATTRIBUTE sAttributeGeneric[] = {
      {CKA_CLASS,             &sClass,             sizeof(CK_OBJECT_CLASS)},
   };

   do
   {

      // Get object attribute CLASS
      pTempBuffer[0] = 0;
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGeneric, DIM(sAttributeGeneric));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // return class value
      return sClass;

   } while (FALSE);

   return CK_NULL_ELEMENT;
}

/*
    FUNCTION:        CK_KEY_TYPE P11_GetKeyType(CK_OBJECT_HANDLE Handle)
*/
CK_KEY_TYPE P11_GetKeyType(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_KEY_TYPE          sKeyType = 0;
   CK_ATTRIBUTE sAttributeGeneric[] = {
      {CKA_KEY_TYPE,             &sKeyType,             sizeof(CK_KEY_TYPE)},
   };

   do
   {

      // Get object attribute key type
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGeneric, DIM(sAttributeGeneric));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // return class value
      return sKeyType;

   } while (FALSE);

   return -1;
}


/*
    FUNCTION:        CK_BBOOL P11_FindObject(CK_OBJECT_HANDLE Handle)
*/
CK_BBOOL P11_FindObject(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_OBJECT_CLASS      sClass = 0;
   CK_ATTRIBUTE sAttributeGeneric[] = {
      {CKA_CLASS,             &sClass,             sizeof(CK_OBJECT_CLASS)},
   };

   do
   {

      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_FindObjectsInit error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_FindKeyObject(CK_OBJECT_HANDLE Handle)
*/
CK_BBOOL P11_FindKeyObject(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_OBJECT_CLASS      sClass = 0;

   do
   {
      // find object
      if (P11_FindObject(Handle) != CK_TRUE)
      {
         break;
      }

      // Get object class
      sClass = P11_GetObjectClass(Handle);

      // check object is a key
      if((sClass == CKO_PUBLIC_KEY) || (sClass == CKO_PRIVATE_KEY) || (sClass == CKO_SECRET_KEY))
      {
         return CK_TRUE;
      }

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_OBJECT_HANDLE P11_FindKeyObjectByLabelOrId(CK_CHAR_PTR sLabel, CK_CHAR_PTR sId)
*/
CK_OBJECT_HANDLE P11_FindKeyObjectByLabelOrId(CK_CHAR_PTR sLabel, CK_CHAR_PTR sId)
{
   CK_OBJECT_CLASS      sClass = 0;
   CK_BYTE              bOffset = 0;
   CK_ULONG             usCount = 1;
   CK_ULONG             uIDLength = 0;
   CK_OBJECT_HANDLE     hAry[1] = { 0 };
   CK_OBJECT_HANDLE     hKey = CK_KEY_NOT_FOUND;;
   CK_BBOOL             bMatchLabel = CK_FALSE;
   CK_BBOOL             bMatchID = CK_FALSE;
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_RV                retCodeAttr = CKR_SESSION_CLOSED;
   CK_ATTRIBUTE sAttributeGeneric[2] = {
      { CKA_LABEL,             pTempBuffer,             0},
      { CKA_ID,                pTempBuffer,             0},
   };

   if ((sLabel == NULL) && (sId == NULL))
   {
      return CK_KEY_NOT_FOUND;
   }

   // Ignore label if NULL for search
   if (sLabel == NULL)
   {
      bMatchLabel = CK_TRUE;
   }
   
   // Ignore ID if NULL for search
   if (sId == NULL)
   {
      bMatchID = CK_TRUE;
   }
   else
   {
      // convert string to byte array
      uIDLength = str_StringtoByteArray(sId, (CK_ULONG)strlen(sId));

      // if length is zero, retrun error
      if (uIDLength == 0)
      {
         printf("wrong CKA_ID value, not hexadecimal \n");
         return CK_KEY_NOT_FOUND;
      }

   }

   // call this function. Required if slot is HA, otherwise getattribute return error. 
   retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

   // check if error. 
   if (retCode != CKR_OK)
   {
      printf("C_FindObjectsInit error code : %s \n", P11Util_DisplayErrorName(retCode));
      return CK_NULL_ELEMENT;
   }

   // Loop while searching objects
   while ((retCode == CKR_OK) && (usCount == 1))
   {
      // get the list of objects
      retCode = P11Functions->C_FindObjects(hSession, hAry, 1, &usCount);

      // if error returned or not object returned, stop the loop
      if ((retCode != CKR_OK) || (usCount == 0))
      {
         break;
      }

      bMatchLabel = (sLabel == NULL) ? CK_TRUE : CK_FALSE;
      bMatchID = (sId == NULL) ? CK_TRUE : CK_FALSE;

      // Check Label
      if (sLabel != NULL)
      {
         sAttributeGeneric[0].usValueLen = TEMP_BUFFER_SIZE;

         // Get object attribute (CKA_LABEL)
         retCodeAttr = P11Functions->C_GetAttributeValue(hSession, hAry[0], &sAttributeGeneric[0], 1);

         if (retCodeAttr == CKR_OK)
         {
            // compare size et array value
            if (sAttributeGeneric[0].usValueLen == strlen(sLabel))
            {
               // compare label
               if (memcmp(sAttributeGeneric[0].pValue, sLabel, sAttributeGeneric[0].usValueLen) == 0)
               {
                  bMatchLabel = CK_TRUE;
               }
            }
         }
      }

      // Check ID
      if (sId != NULL)
      {
         sAttributeGeneric[1].usValueLen = TEMP_BUFFER_SIZE;

         // Get object attribute (CKA_ID)
         retCodeAttr = P11Functions->C_GetAttributeValue(hSession, hAry[0], &sAttributeGeneric[1], 1);

         if (retCodeAttr == CKR_OK)
         {
            // compare size et array value
            if (sAttributeGeneric[1].usValueLen == uIDLength)
            {
               // compare ID
               if (memcmp(sAttributeGeneric[1].pValue, sId, sAttributeGeneric[1].usValueLen) == 0)
               {
                  bMatchID = CK_TRUE;
               }
            }
         }
      }

      // if both match, return handle
      if ((bMatchLabel == CK_TRUE) && (bMatchID == CK_TRUE))
      {
         // Set the key handle
         hKey = hAry[0];

         // stop loop
         break;
      }

   }

   //close session
   P11Functions->C_FindObjectsFinal(hSession);

   // return hKey (NULL or valid handle)
   return hKey;
}

/*
    FUNCTION:        CK_BBOOL P11_GetBooleanAttribute(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute)
*/
CK_BBOOL P11_GetBooleanAttribute(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_BBOOL             bCKA_Attribute = CK_FALSE;
   CK_ATTRIBUTE sAttributeGeneric[] = {
      {cAttribute,             &bCKA_Attribute,             sizeof(CK_BBOOL)},
   };

   do
   {
      // Get object attribute (CLASS and Label)
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGeneric, DIM(sAttributeGeneric));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      return bCKA_Attribute;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_LONG P11_GetObjectSize(CK_OBJECT_HANDLE Handle)
*/
CK_LONG P11_GetObjectSize(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_LONG              ObjectSize = 0;

   do
   {
      // Get object attribute (CLASS and Label)
      retCode = P11Functions->C_GetObjectSize(hSession, Handle, &ObjectSize);

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetObjectSize error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      return ObjectSize;

   } while (FALSE);

   return 0;
}

/*
    FUNCTION:        CK_LONG P11_GetKeyLength(CK_OBJECT_HANDLE Handle)
*/
CK_LONG P11_GetKeyLength(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_LONG              keySize = 0;
   CK_ATTRIBUTE sAttributeGeneric[] = {
      {CKA_VALUE_LEN,             &keySize,             sizeof(CK_OBJECT_CLASS)},
   };

   do
   {

      // Get object attribute key type
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGeneric, DIM(sAttributeGeneric));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // return class value
      return keySize;

   } while (FALSE);

   return 0;
}

/*
    FUNCTION:        CK_BBOOL P11_GetDsaPublicKey(CK_OBJECT_HANDLE Handle, DSA_PUBLIC_KEY sRsaPublicKey)
*/
CK_BBOOL P11_GetDsaPublicKey(CK_OBJECT_HANDLE Handle,DSA_PUBLIC_KEY* dsapublickey)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;

   CK_ATTRIBUTE pubDSATemplate[] = {
   {CKA_PRIME,          &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME],      MAX_COMPONENT_SIZE},
   {CKA_BASE,           &pTempBuffer[TEMP_BUFFER_OFFSET_BASE],       MAX_COMPONENT_SIZE},
   {CKA_VALUE,          &pTempBuffer[TEMP_BUFFER_OFFSET_PUBKEY],     MAX_COMPONENT_SIZE},
   {CKA_SUBPRIME,       &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME],   MAX_COMPONENT_SIZE},
   };

   do
   {
      /* get and display dsa domain key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubDSATemplate, DIM(pubDSATemplate));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // get base
      dsapublickey->sDomain.sBase = &pTempBuffer[TEMP_BUFFER_OFFSET_BASE];
      dsapublickey->sDomain.uBaseLength = pubDSATemplate[1].usValueLen;

      // get prime
      dsapublickey->sDomain.sPrime = &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME];
      dsapublickey->sDomain.uPrimeLength = pubDSATemplate[0].usValueLen;

      // get sub prime
      dsapublickey->sDomain.sSubPrime = &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME];
      dsapublickey->sDomain.uSubPrimeLength = pubDSATemplate[3].usValueLen;

      // get public key
      dsapublickey->sPublicKey = &pTempBuffer[TEMP_BUFFER_OFFSET_PUBKEY]; 
      dsapublickey->uPublicKeyLength = pubDSATemplate[2].usValueLen;

      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GetDsaPublicKey(CK_KEY_TYPE skeyType, CK_OBJECT_HANDLE Handle, DH_PUBLIC_KEY dhpublickey)
*/
CK_BBOOL P11_GetDHPublicKey(CK_OBJECT_HANDLE Handle, DH_PUBLIC_KEY* dhpublickey, CK_KEY_TYPE skeyType)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_LONG              uTemplateSize;

   CK_ATTRIBUTE pubDSATemplate[] = {
   {CKA_PRIME,          &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME],      MAX_COMPONENT_SIZE},
   {CKA_BASE,           &pTempBuffer[TEMP_BUFFER_OFFSET_BASE],       MAX_COMPONENT_SIZE},
   {CKA_VALUE,          &pTempBuffer[TEMP_BUFFER_OFFSET_PUBKEY],     MAX_COMPONENT_SIZE},
   {CKA_SUBPRIME,       &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME],   MAX_COMPONENT_SIZE},
   };

   do
   {
      uTemplateSize = DIM(pubDSATemplate);

      // if key DH, don't request CKA_SUBPRIME
      if (skeyType == CKK_DH)
      {
         uTemplateSize--;
      }

      /* get dh domain key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubDSATemplate, uTemplateSize);

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // get base
      dhpublickey->sDomain.sBase = &pTempBuffer[TEMP_BUFFER_OFFSET_BASE];
      dhpublickey->sDomain.uBaseLength = pubDSATemplate[1].usValueLen;

      // get prime
      dhpublickey->sDomain.sPrime = &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME];
      dhpublickey->sDomain.uPrimeLength = pubDSATemplate[0].usValueLen;

      // get public key
      dhpublickey->sPublicKey = &pTempBuffer[TEMP_BUFFER_OFFSET_PUBKEY];
      dhpublickey->uPublicKeyLength = pubDSATemplate[2].usValueLen;
      
      // if key DH, get sub prime
      if (skeyType != CKK_DH)
      {
         dhpublickey->sDomain.sSubPrime = &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME];
         dhpublickey->sDomain.uSubPrimeLength = pubDSATemplate[3].usValueLen; 
      }
      else
      {
         dhpublickey->sDomain.sSubPrime = NULL;
         dhpublickey->sDomain.uSubPrimeLength = 0;
      }

      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}


/*
    FUNCTION:        CK_BBOOL P11_GetRsaPublicKey(CK_OBJECT_HANDLE Handle, RSA_PUBLIC_KEY sRsaPublicKey)
*/
CK_BBOOL P11_GetRsaPublicKey(CK_OBJECT_HANDLE Handle, RSA_PUBLIC_KEY * rsapublickey)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_ATTRIBUTE pubRsaTemplate[] = {
      {CKA_MODULUS,           &pTempBuffer[TEMP_BUFFER_OFFSET_MODULUS],       MAX_COMPONENT_SIZE},
      {CKA_PUBLIC_EXPONENT,   &pTempBuffer[TEMP_BUFFER_OFFSET_PUBEXP],        MAX_COMPONENT_SIZE},
   };

   do
   {
      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // Get object attribute (modulus and public exponant)
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubRsaTemplate, DIM(pubRsaTemplate));
      
      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // update rsapublickey
      rsapublickey->sModulus = &pTempBuffer[TEMP_BUFFER_OFFSET_MODULUS];
      rsapublickey->sExponent = &pTempBuffer[TEMP_BUFFER_OFFSET_PUBEXP];
      rsapublickey->uModulusLength = pubRsaTemplate[0].usValueLen;
      rsapublickey->uExponentLength = pubRsaTemplate[1].usValueLen;
      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GetEccPublicKey(CK_OBJECT_HANDLE Handle, EC_PUBLIC_KEY* eccpublickey)
*/
CK_BBOOL P11_GetEccPublicKey(CK_OBJECT_HANDLE Handle, EC_PUBLIC_KEY* eccpublickey, CK_KEY_TYPE ckTypeEc)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   P11_EDDSA_OID_CONVERT* eddsa_oid_convert;
   CK_ATTRIBUTE pubEccTemplate[] = {
      {CKA_ECDSA_PARAMS,      &pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID],        TEMP_BUFFER_SIZE},
      {CKA_EC_POINT,          &pTempBuffer[TEMP_BUFFER_OFFSET_ECPUBKEY],       TEMP_BUFFER_SIZE},
   };

   do
   {
      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // Get object attribute (modulus and public exponant)
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubEccTemplate, DIM(pubEccTemplate));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      switch (ckTypeEc)
      {
      case CKK_ECDSA:
      case CKK_SM2:
         // Push oid in eccpublickey
         eccpublickey->sOid = &pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID];
         eccpublickey->uOidSize = pubEccTemplate[0].usValueLen;
         break;
      case CKK_EC_EDWARDS:
      case CKK_EC_EDWARDS_OLD:
      case CKK_EC_MONTGOMERY:
      case CKK_EC_MONTGOMERY_OLD:
         // Warning EDDSA : oid mismatch between hsm oid and standart oid in public key
         eddsa_oid_convert = P11Util_EddsaConvertOidToStd(&pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID], pubEccTemplate[0].usValueLen);

         if (eddsa_oid_convert == NULL)
         {
            printf("P11_GetEccPublicKey : invalid OID");
            return CK_FALSE;
         }
         // Push oid in eccpublickey
         eccpublickey->sOid = eddsa_oid_convert->sOidStd;
         eccpublickey->uOidSize = eddsa_oid_convert->uOidStdLength;
      default:
         break;
      }

      // public point is encapuslated in tag 0x04, why ????
      // remove this TLV and get the key in uncompressed format
      if(asn1_Check_SetTlv(&pTempBuffer[TEMP_BUFFER_OFFSET_ECPUBKEY], pubEccTemplate[1].usValueLen) == CK_FALSE)
      {
         break;
      }

      // Check tag Sequence
      if (asn1_Check_tl(0x04) == CK_FALSE)
      {
         break;
      }

      // Push public key in uncompressed format in eccpublickey
      eccpublickey->sPublicPoint = asn1_Check_GetCurrentValueBuffer();
      eccpublickey->uPublicPointLength = asn1_Check_GetCurrentValueLen();

      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GetMLDSAPublicKey(CK_OBJECT_HANDLE Handle, ML_DSA_PUBLIC_KEY* smldsapublickey)
*/
CK_BBOOL P11_GetMLDSAPublicKey(CK_OBJECT_HANDLE Handle, ML_DSA_PUBLIC_KEY* smldsapublickey)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_ATTRIBUTE pubMLDSATemplate[] = {
      {CKA_PARAMETER_SET,     &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PARAM],      sizeof(CK_ML_DSA_PARAMETER_SET_TYPE)},
      {CKA_VALUE,             &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_VALUE],      MAX_COMPONENT_PQC_SIZE},
   };

   do
   {
      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // Get object attribute
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubMLDSATemplate, DIM(pubMLDSATemplate));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // update mldsapublickey
      smldsapublickey->sPublicKey = &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_VALUE];
      smldsapublickey->uPublicKeyLength = pubMLDSATemplate[1].usValueLen;
      smldsapublickey->uML_DSA_Parameter_Set = pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PARAM];
      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GetMLKEMPublicKey(CK_OBJECT_HANDLE Handle, ML_KEM_PUBLIC_KEY* smlkempublickey)
*/
CK_BBOOL P11_GetMLKEMPublicKey(CK_OBJECT_HANDLE Handle, ML_KEM_PUBLIC_KEY* smlkempublickey)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_ATTRIBUTE pubMLKEMTemplate[] = {
      {CKA_PARAMETER_SET,     &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PARAM],      sizeof(CK_ML_KEM_PARAMETER_SET_TYPE)},
      {CKA_VALUE,             &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_VALUE],      MAX_COMPONENT_PQC_SIZE},
   };

   do
   {
      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // Get object attribute
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubMLKEMTemplate, DIM(pubMLKEMTemplate));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // update mlkempublickey
      smlkempublickey->sPublicKey = &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_VALUE];
      smlkempublickey->uPublicKeyLength = pubMLKEMTemplate[1].usValueLen;
      smlkempublickey->uML_KEM_Parameter_Set = pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PARAM];
      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GetLMSPublicKey(CK_OBJECT_HANDLE Handle, LMS_PUBLIC_KEY* sLmspublickey)
*/
CK_BBOOL P11_GetLMSPublicKey(CK_OBJECT_HANDLE Handle, LMS_PUBLIC_KEY* sLmspublickey)
{
   CK_RV                retCode = CKR_SESSION_CLOSED;
   CK_ULONG             uHSS_level = 0;
   CK_LMS_TYPE          uLMS_Type = 0;
   CK_LMOTS_TYPE        uLMOTS_level = 0;

   CK_ATTRIBUTE pubLMSTemplate[] = {
      {CKA_HSS_LEVELS,           &uHSS_level,                                 sizeof(CK_HSS_LEVELS)},
      {CKA_HSS_LMS_TYPE,         &uLMS_Type,                                  sizeof(CK_LMS_TYPE)},
      {CKA_HSS_LMOTS_TYPE,       &uLMOTS_level,                               sizeof(CK_LMOTS_TYPE)},
      {CKA_VALUE,                &pTempBuffer[TEMP_BUFFER_OFFSET_HSS_PARAM],  TEMP_BUFFER_SIZE},
   };

   do
   {
      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // Get object attribute
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubLMSTemplate, DIM(pubLMSTemplate));

      // check if error. 
      if (retCode != CKR_OK)
      {
         printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // update mlkempublickey
      sLmspublickey->sPublicKey = &pTempBuffer[TEMP_BUFFER_OFFSET_HSS_PARAM];
      sLmspublickey->uPublicKeyLength = pubLMSTemplate[3].usValueLen;
      sLmspublickey->uHSS_Levels = uHSS_level;
      sLmspublickey->uLmsType = uLMS_Type;
      sLmspublickey->uLmotsType = uLMOTS_level;
      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;

}

/*
    FUNCTION:        void P11_DisplayCertificate(CK_KEY_TYPE  skeyType)
*/
void P11_DisplayCertificate(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_OK;
   CK_CERTIFICATE_TYPE  certType = 0;

   CK_ATTRIBUTE sAttributeGenericCertAttribute[] = {
   {CKA_CERTIFICATE_TYPE,  &certType,           sizeof(CK_CERTIFICATE_TYPE)},
   };

   /* get and display cert attributes */
   retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGenericCertAttribute, DIM(sAttributeGenericCertAttribute));

   if (certType == CKC_X_509)
   {
      CK_ATTRIBUTE CertObject[] = {
         {CKA_SUBJECT,              &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_1],     MAX_CERTIFICATE_SIZE},
         {CKA_ISSUER,               &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_2],     MAX_CERTIFICATE_SIZE},
      };

      /* get and display cert key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, CertObject, DIM(CertObject));

      printf("CertificateType=X.509\n");
      str_DisplayByteArraytoString("Subject=", &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_1], CertObject[0].usValueLen);
      str_DisplayByteArraytoString("Issuer=", &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_2], CertObject[1].usValueLen);

      CertObject[0].type = CKA_SERIAL_NUMBER;
      CertObject[0].usValueLen = MAX_CERTIFICATE_SIZE;
      CertObject[1].type = CKA_ID;
      CertObject[1].usValueLen = MAX_CERTIFICATE_SIZE;

      /* get and display cert attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, CertObject, DIM(CertObject));

      str_DisplayByteArraytoString("SerialNumber=", &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_1], CertObject[0].usValueLen);
      str_DisplayByteArraytoString("Id=", &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_2], CertObject[1].usValueLen);

      CertObject[0].type = CKA_VALUE;
      CertObject[0].usValueLen = TEMP_BUFFER_SIZE;

      /* get and display cert attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, CertObject, 1);

      str_DisplayByteArraytoString("Value=", &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_1], CertObject[0].usValueLen);
   }
}

/*
    FUNCTION:        void P11_DisplayDataObject(CK_KEY_TYPE  skeyType)
*/
void P11_DisplayDataObject(CK_OBJECT_HANDLE Handle)
{
   CK_RV                retCode = CKR_OK;

   CK_ATTRIBUTE DataObject[] = {
   {CKA_APPLICATION,       &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_1],       MAX_CERTIFICATE_SIZE},
   {CKA_VALUE,             &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_2],       MAX_CERTIFICATE_SIZE},
   };

   /* get and display do attributes */
   retCode = P11Functions->C_GetAttributeValue(hSession, Handle, &DataObject[0], DIM(DataObject));

   // Set the end of string to the end of buffer
   if (DataObject[0].usValueLen >= MAX_CERTIFICATE_SIZE)
   {
      printf("Application= Cannot print value, size too big, you can use readattribute command instead\n");
   }
   else
   {
      pTempBuffer[DataObject[0].usValueLen] = 0;
      printf("Application=%s\n", pTempBuffer);
   }

   if (DataObject[1].usValueLen >= MAX_CERTIFICATE_SIZE)
   {
      printf("Value= Cannot print value, size too big, you can use readattribute command instead\n");
   }
   else
   {
      str_DisplayByteArraytoString("Value=", &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_2], DataObject[1].usValueLen);
   }

}

/*
    FUNCTION:        void P11_DisplaySecretKey(CK_KEY_TYPE  skeyType)
*/
void P11_DisplayProprietaryKeyAttribute(CK_OBJECT_HANDLE Handle, CK_OBJECT_CLASS sClass)
{
   CK_RV                retCode = CKR_OK;
   CK_KEY_STATUS        sKeyStatus = {0};
   CK_BBOOL             bCKA_CcmPrivate = CK_FALSE;
   CK_BBOOL             bCKA_Assigned = CK_FALSE;
   CK_ULONG             sKeyFlagCount = 0;
   CK_ULONG             sTemplateSize = 9;


#define TEMP_BUFFER_OFFSET_SHA1_FINGERPRINT        0
#define TEMP_BUFFER_OFFSET_SHA256_FINGERPRINT      (CK_ULONG)(TEMP_BUFFER_OFFSET_SHA1_FINGERPRINT + (CK_ULONG)100)
#define TEMP_BUFFER_OFFSET_OUID                    (CK_ULONG)(TEMP_BUFFER_OFFSET_SHA256_FINGERPRINT + (CK_ULONG)100)
#define TEMP_BUFFER_EKM_UID                        (CK_ULONG)(TEMP_BUFFER_OFFSET_OUID + (CK_ULONG)100)
#define TEMP_BUFFER_GENERIC1                       (CK_ULONG)(TEMP_BUFFER_EKM_UID + (CK_ULONG)100)
#define TEMP_BUFFER_GENERIC2                       (CK_ULONG)(TEMP_BUFFER_GENERIC1 + (CK_ULONG)100)
#define TEMP_BUFFER_GENERIC3                       (CK_ULONG)(TEMP_BUFFER_GENERIC2 + (CK_ULONG)100)

   CK_ATTRIBUTE LunaTemplate[] = {
      {CKA_CCM_PRIVATE,             &bCKA_CcmPrivate,       sizeof(CK_BBOOL)},
      {CKA_FINGERPRINT_SHA1,        &pTempBuffer[TEMP_BUFFER_OFFSET_SHA1_FINGERPRINT],       20},
      {CKA_FINGERPRINT_SHA256,      &pTempBuffer[TEMP_BUFFER_OFFSET_SHA256_FINGERPRINT],     32},
      {CKA_OUID,                    &pTempBuffer[TEMP_BUFFER_OFFSET_OUID],                   100},
      {CKA_EKM_UID,                 &pTempBuffer[TEMP_BUFFER_EKM_UID],                       100},
      {CKA_GENERIC_1,               &pTempBuffer[TEMP_BUFFER_GENERIC1],                      100},
      {CKA_GENERIC_2,               &pTempBuffer[TEMP_BUFFER_GENERIC2],                      100},
      {CKA_GENERIC_3,               &pTempBuffer[TEMP_BUFFER_GENERIC3],                      100},
      {CKA_KEY_STATUS,              &sKeyStatus,                                             sizeof(CK_KEY_STATUS)},
      // to exclude for public key
      {CKA_ASSIGNED,                &bCKA_Assigned,                                          sizeof(CK_BBOOL)},
      {CKA_FAILED_KEY_AUTH_COUNT,   &sKeyFlagCount,                                          sizeof(CK_ULONG)},
   };

   // exclude for public key the 2 last attributes in the array
   if (sClass != CKO_PUBLIC_KEY)
   {
      sTemplateSize = DIM(LunaTemplate);
   }

   /* get attributes */
   retCode = P11Functions->C_GetAttributeValue(hSession, Handle, LunaTemplate, sTemplateSize);

   printf("\nProprietary Attributes :\n");

   printf("ccm_private=%s\n", P11Util_DisplayBooleanName(bCKA_CcmPrivate));
   if (sClass != CKO_PUBLIC_KEY)
   {
      printf("Assigned=%s\n", P11Util_DisplayBooleanName(bCKA_Assigned));
   }
   // display attributes
   str_DisplayByteArraytoString("Sha1FingerPrint=", &pTempBuffer[TEMP_BUFFER_OFFSET_SHA1_FINGERPRINT], LunaTemplate[1].usValueLen);
   str_DisplayByteArraytoString("Sha256FingerPrint=", &pTempBuffer[TEMP_BUFFER_OFFSET_SHA256_FINGERPRINT], LunaTemplate[2].usValueLen);
   str_DisplayByteArraytoString("ouid=", &pTempBuffer[TEMP_BUFFER_OFFSET_OUID], LunaTemplate[3].usValueLen);
   str_DisplayByteArraytoString("ekm_uid=", &pTempBuffer[TEMP_BUFFER_EKM_UID], LunaTemplate[4].usValueLen);
   str_DisplayByteArraytoString("generic1=", &pTempBuffer[TEMP_BUFFER_GENERIC1], LunaTemplate[5].usValueLen);
   str_DisplayByteArraytoString("generic2=", &pTempBuffer[TEMP_BUFFER_GENERIC2], LunaTemplate[6].usValueLen);
   str_DisplayByteArraytoString("generic3=", &pTempBuffer[TEMP_BUFFER_GENERIC3], LunaTemplate[7].usValueLen);

   printf("KeyStatus\n\tFlag=%02X\n\tKeyStatus Failed Key Authorization Limit=%i\n", sKeyStatus.flags, sKeyStatus.failedAuthCountLimit);

   if (sClass != CKO_PUBLIC_KEY)
   {
      printf("FailedKeyAuthCount=%04X\n", sKeyFlagCount);
   }
}
/*
    FUNCTION:        void P11_DisplaySecretKey(CK_KEY_TYPE  skeyType)
*/
void P11_DisplaySecretKey(CK_OBJECT_HANDLE Handle, CK_KEY_TYPE  skeyType)
{
   CK_RV                retCode = CKR_OK;
   CK_LONG              skeySize = 0;
   CK_BBOOL             bCKA_Sensitive = CK_FALSE;
   CK_BBOOL             bCKA_AlwaysSensitive = CK_FALSE;
   CK_BBOOL             bCKA_Encrypt = CK_FALSE;
   CK_BBOOL             bCKA_Decrypt = CK_FALSE;
   CK_BBOOL             bCKA_Sign = CK_FALSE;
   CK_BBOOL             bCKA_Verify = CK_FALSE;
   CK_BBOOL             bCKA_Derive = CK_FALSE;
   CK_BBOOL             bCKA_Wrap = CK_FALSE;
   CK_BBOOL             bCKA_Unwrap = CK_FALSE;
   CK_BBOOL             bCKA_Extractable = CK_FALSE;
   CK_BBOOL             bCKA_NeverExtractable = CK_FALSE;

   CK_ATTRIBUTE SymTemplate[] = {
   {CKA_ENCRYPT,           &bCKA_Encrypt,          sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &bCKA_Sensitive,        sizeof(CK_BBOOL)},
   {CKA_ALWAYS_SENSITIVE,  &bCKA_AlwaysSensitive,  sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &bCKA_Decrypt,          sizeof(CK_BBOOL)},
   {CKA_SIGN,              &bCKA_Sign,             sizeof(CK_BBOOL)},
   {CKA_VERIFY,            &bCKA_Verify,           sizeof(CK_BBOOL)},
   {CKA_WRAP,              &bCKA_Wrap,             sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &bCKA_Unwrap,           sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &bCKA_Derive,           sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &bCKA_Extractable,      sizeof(CK_BBOOL)},
   {CKA_NEVER_EXTRACTABLE, &bCKA_NeverExtractable, sizeof(CK_BBOOL)},
   {CKA_VALUE_LEN,         &skeySize,              sizeof(CK_LONG) },
   {CKA_CHECK_VALUE,       &pTempBuffer[0],        TEMP_BUFFER_SIZE},
   };

   /* get and display RSA public key attributes */
   retCode = P11Functions->C_GetAttributeValue(hSession, Handle, SymTemplate, DIM(SymTemplate));

   printf("Sensitive=%s\n", P11Util_DisplayBooleanName(bCKA_Sensitive));
   printf("AlwaysSensitive=%s\n", P11Util_DisplayBooleanName(bCKA_AlwaysSensitive));
   printf("Extractable=%s\n", P11Util_DisplayBooleanName(bCKA_Extractable));
   printf("NeverExtractable=%s\n", P11Util_DisplayBooleanName(bCKA_NeverExtractable));
   printf("Encrypt=%s\n", P11Util_DisplayBooleanName(bCKA_Encrypt));
   printf("Decrypt=%s\n", P11Util_DisplayBooleanName(bCKA_Decrypt));
   printf("Sign=%s\n", P11Util_DisplayBooleanName(bCKA_Sign));
   printf("Verify=%s\n", P11Util_DisplayBooleanName(bCKA_Verify));
   printf("Derive=%s\n", P11Util_DisplayBooleanName(bCKA_Derive));
   printf("Wrap=%s\n", P11Util_DisplayBooleanName(bCKA_Wrap));
   printf("Unwrap=%s\n", P11Util_DisplayBooleanName(bCKA_Unwrap));
   printf("KeyLength=%i\n", skeySize);
   str_DisplayByteArraytoString("KeyCheckValue=", pTempBuffer, SymTemplate[12].usValueLen);

   // display proprietary key attributes
   P11_DisplayProprietaryKeyAttribute(Handle, CKO_SECRET_KEY);
}

/*
    FUNCTION:        void P11_DisplayPrivateKey(CK_KEY_TYPE  skeyType)
*/
void P11_DisplayPrivateKey(CK_OBJECT_HANDLE Handle, CK_KEY_TYPE  skeyType)
{
   CK_RV                retCode = CKR_OK;
   CK_LONG              skeySize = 0;
   CK_BBOOL             bCKA_Sensitive = CK_FALSE;
   CK_BBOOL             bCKA_AlwaysSensitive = CK_FALSE;
   CK_BBOOL             bCKA_Decrypt = CK_FALSE;
   CK_BBOOL             bCKA_Sign = CK_FALSE;
   CK_BBOOL             bCKA_Unwrap = CK_FALSE;
   CK_BBOOL             bCKA_Extractable = CK_FALSE;
   CK_BBOOL             bCKA_NeverExtractable = CK_FALSE;

   CK_ATTRIBUTE privTemplate[] = {
   {CKA_SENSITIVE,         &bCKA_Sensitive,        sizeof(CK_BBOOL)},
   {CKA_ALWAYS_SENSITIVE,  &bCKA_AlwaysSensitive,  sizeof(CK_BBOOL)},
   {CKA_SIGN,              &bCKA_Sign,             sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &bCKA_Extractable,      sizeof(CK_BBOOL)},
   {CKA_NEVER_EXTRACTABLE, &bCKA_NeverExtractable, sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &bCKA_Decrypt,          sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &bCKA_Unwrap,           sizeof(CK_BBOOL)},
   };
   /* get and display private public key attributes */
   retCode = P11Functions->C_GetAttributeValue(hSession, Handle, privTemplate, DIM(privTemplate));
   printf("Sensitive=%s\n", P11Util_DisplayBooleanName(bCKA_Sensitive));
   printf("AlwaysSensitive=%s\n", P11Util_DisplayBooleanName(bCKA_AlwaysSensitive));
   printf("Extractable=%s\n", P11Util_DisplayBooleanName(bCKA_Extractable));
   printf("NeverExtractable=%s\n", P11Util_DisplayBooleanName(bCKA_NeverExtractable));
   printf("Sign=%s\n", P11Util_DisplayBooleanName(bCKA_Sign));
   printf("Decrypt=%s\n", P11Util_DisplayBooleanName(bCKA_Decrypt));
   printf("Unwrap=%s\n", P11Util_DisplayBooleanName(bCKA_Unwrap));

   switch (skeyType)
   {
      // ecc keys
   case CKK_ECDSA:
   case CKK_SM2:
   case CKK_EC_EDWARDS:
   case CKK_EC_EDWARDS_OLD:
   case CKK_EC_MONTGOMERY:
   case CKK_EC_MONTGOMERY_OLD:
   {
      // if ecdsa private
      CK_ATTRIBUTE pubEcdsaTemplate[] = {
         {CKA_ECDSA_PARAMS,      &pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID],        MAX_COMPONENT_SIZE},
         {CKA_EC_POINT,          &pTempBuffer[TEMP_BUFFER_OFFSET_ECPUBKEY],      MAX_COMPONENT_SIZE},
      };

      /* get and display ECDSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubEcdsaTemplate, DIM(pubEcdsaTemplate));
      str_DisplayByteArraytoString("CurveOID=", &pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID], pubEcdsaTemplate[0].usValueLen);
      P11Util_DisplayOIDName(&pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID], (CK_BYTE)pubEcdsaTemplate[0].usValueLen);
      str_DisplayByteArraytoString("PublicPoint=", &pTempBuffer[TEMP_BUFFER_OFFSET_ECPUBKEY], pubEcdsaTemplate[1].usValueLen);
      break;
   }
   case CKK_RSA:
      // if rsa private
   {
      CK_ATTRIBUTE privRsaTemplate[] = {
         {CKA_MODULUS,           &pTempBuffer[TEMP_BUFFER_OFFSET_MODULUS],    MAX_COMPONENT_SIZE},
         {CKA_PUBLIC_EXPONENT,   &pTempBuffer[TEMP_BUFFER_OFFSET_PUBEXP],     MAX_COMPONENT_SIZE},
         {CKA_MODULUS_BITS,      &skeySize,           sizeof(CK_LONG)},
      };

      /* get and display RSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, privRsaTemplate, DIM(privRsaTemplate));
      printf("ModulusSize=%i\n", skeySize);
      str_DisplayByteArraytoString("Modulus=", &pTempBuffer[TEMP_BUFFER_OFFSET_MODULUS], privRsaTemplate[0].usValueLen);
      str_DisplayByteArraytoString("PublicExpnonant=", &pTempBuffer[TEMP_BUFFER_OFFSET_PUBEXP], privRsaTemplate[1].usValueLen);
      break;
   }
   // if dh private
   case CKK_DH:
   case CKK_X9_42_DH:
   case CKK_DSA:
   {
      CK_ATTRIBUTE pubDHTemplate[] = {
         {CKA_PRIME,          &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME],      MAX_COMPONENT_SIZE},
         {CKA_BASE,           &pTempBuffer[TEMP_BUFFER_OFFSET_BASE],       MAX_COMPONENT_SIZE},
         {CKA_SUBPRIME,       &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME],   MAX_COMPONENT_SIZE},
      };

      /* get and display dh domain key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubDHTemplate, 2);

      // if x9 42 key, get the sub prime
      if ((skeyType == CKK_X9_42_DH) || (skeyType == CKK_DSA))
      {
         // get and display the subprime
         retCode = P11Functions->C_GetAttributeValue(hSession, Handle, &pubDHTemplate[2], 1);
      }
      printf("KeySize=%i\n", pubDHTemplate[0].usValueLen << 3);
      str_DisplayByteArraytoString("Prime=", &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME], pubDHTemplate[0].usValueLen);
      printf("\n");
      str_DisplayByteArraytoString("Base=", &pTempBuffer[TEMP_BUFFER_OFFSET_BASE], pubDHTemplate[1].usValueLen);
      printf("\n");
      if ((skeyType == CKK_X9_42_DH) || (skeyType == CKK_DSA))
      {
         str_DisplayByteArraytoString("SubPrime=", &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME], pubDHTemplate[2].usValueLen);
      }
      break;

   //  if ml dsa key
   case CKK_ML_DSA:
   {
      P11_ML_DSA_KEY* sML_DSA_Key;
      ML_DSA_PUBLIC_KEY sML_DSA_PublicKey = {0};
      CK_ATTRIBUTE pubMLDSATemplate[] = {
               {CKA_PARAMETER_SET,     &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PARAM],      sizeof(CK_ML_DSA_PARAMETER_SET_TYPE)},
               {CKA_PUBLIC_KEY_INFO,   &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PK_INFO],    MAX_COMPONENT_PQC_SIZE},
      };

      /* get and display ML DSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubMLDSATemplate, DIM(pubMLDSATemplate));

      sML_DSA_Key = P11Util_GetML_DSA_ParameterFromParameterSet(*(CK_ML_DSA_PARAMETER_SET_TYPE*)(pubMLDSATemplate[0].pValue));

      printf("KeySize=%i\n", sML_DSA_Key->sPrivateKeySize);
      printf("ParameterSet=%s (0x%08X)\n", sML_DSA_Key->sName, sML_DSA_Key->uML_DSA_Parameter_Set);

      pksc8_Check_PublicKeyInfoMLDSA(&sML_DSA_PublicKey, &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PK_INFO], pubMLDSATemplate[1].usValueLen);

      str_DisplayByteArraytoString("PublicKey=", sML_DSA_PublicKey.sPublicKey, sML_DSA_PublicKey.uPublicKeyLength);
      break;
   }

   // if ml KEM key
   case CKK_ML_KEM:
   {
      P11_ML_KEM_KEY* sML_KEM_Key;
      ML_KEM_PUBLIC_KEY sML_KEM_PublicKey = { 0 };
      CK_BBOOL             bCKA_Decapsulate = CK_FALSE;
      CK_ATTRIBUTE pubMLKEMTemplate[] = {
               {CKA_DECAPSULATE,       &bCKA_Decapsulate,                                 sizeof(CK_BBOOL)},
               {CKA_PARAMETER_SET,     &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PARAM],      sizeof(CK_ML_DSA_PARAMETER_SET_TYPE)},
               {CKA_PUBLIC_KEY_INFO,   &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PK_INFO],    MAX_COMPONENT_PQC_SIZE},
      };
      
      /* get and display ML DSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubMLKEMTemplate, DIM(pubMLKEMTemplate));

      // display CKA_ENCAPSULATE
      printf("Decapsulate=%s\n", P11Util_DisplayBooleanName(bCKA_Decapsulate));

      sML_KEM_Key = P11Util_GetML_KEM_ParameterFromParameterSet(*(CK_ML_KEM_PARAMETER_SET_TYPE*)(pubMLKEMTemplate[1].pValue));

      if (sML_KEM_Key != NULL)
      {
         printf("KeySize=%i\n", sML_KEM_Key->sPrivateKeySize);
         printf("ParameterSet=%s (0x%08X)\n", sML_KEM_Key->sName, sML_KEM_Key->uML_KEM_Parameter_Set);
      }

      pksc8_Check_PublicKeyInfoMLKEM(&sML_KEM_PublicKey, &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PK_INFO], pubMLKEMTemplate[2].usValueLen);
      str_DisplayByteArraytoString("PublicKey=", sML_KEM_PublicKey.sPublicKey, sML_KEM_PublicKey.uPublicKeyLength);
      break;

   }

   // if LMS and HSS keys
   case CKK_HSS:
   {
      CK_HSS_LEVELS  uHSS_level = 0;
      CK_LMS_TYPE    uLMS_Type[MAX_HSS_LEVEL] = { 0 };
      CK_LMOTS_TYPE  uLMOTS_level[MAX_HSS_LEVEL] = { 0 };
      CK_ULONG       uRemainingSig = 0;

      CK_ATTRIBUTE privHSSTemplate[] = {
            {CKA_HSS_LEVELS,           &uHSS_level,                                 sizeof(CK_HSS_LEVELS)},
            {CKA_HSS_LMS_TYPES,        &uLMS_Type[0],                               (CK_ULONG)sizeof(CK_LMS_TYPE) * MAX_HSS_LEVEL},
            {CKA_HSS_LMOTS_TYPES,      &uLMOTS_level[0],                            (CK_ULONG)sizeof(CK_LMOTS_TYPE) * MAX_HSS_LEVEL},
            {CKA_PUBLIC_KEY,           &pTempBuffer[TEMP_BUFFER_OFFSET_HSS_PARAM],  TEMP_BUFFER_SIZE},
            {CKA_HSS_KEYS_REMAINING,   &uRemainingSig,                              sizeof(CK_ULONG)},
      };
      

      /* get and display ML DSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, privHSSTemplate, DIM(privHSSTemplate));

      printf("HSSLevel=%i", uHSS_level);
      if (uHSS_level == 1)
      {
         printf(" (LMS Key)\n");
      }
      else
      {
         printf("\n");
      }
      // display LMS type and LMOTS for each level
      for (CK_BYTE bLoop = 0; bLoop < uHSS_level; bLoop++)
      {
         printf("LMS-Type(Level %i)=%i (%s)\n", bLoop +1,  uLMS_Type[bLoop], P11Util_GetLMSTypeName(uLMS_Type[0]));
         printf("LMOTS-Type(Level %i)=%i (%s)\n", bLoop + 1, uLMOTS_level[bLoop], P11Util_GetLMOTSTypeName(uLMOTS_level[0]));
      }

      // display remaining siganture
      printf("KeyRemaining=%u\n", uRemainingSig);

      // display public key
      str_DisplayByteArraytoString("PublicKey=", &pTempBuffer[TEMP_BUFFER_OFFSET_HSS_PARAM], privHSSTemplate[3].usValueLen);
      break;
   }

   default:
      break;
   }
   }
   // display proprietary key attributes
   P11_DisplayProprietaryKeyAttribute(Handle, CKO_PRIVATE_KEY);
}

/*
    FUNCTION:        void P11_DisplayPublicKey(CK_KEY_TYPE  skeyType)
*/
void P11_DisplayPublicKey(CK_OBJECT_HANDLE Handle, CK_KEY_TYPE  skeyType)
{
   CK_RV                retCode = CKR_OK;
   CK_LONG              skeySize = 0;
   CK_BBOOL             bCKA_Encrypt = CK_FALSE;
   CK_BBOOL             bCKA_Verify = CK_FALSE;
   CK_BBOOL             bCKA_Wrap = CK_FALSE;

   CK_ATTRIBUTE pubTemplate[] = {
   {CKA_VERIFY,            &bCKA_Verify,        sizeof(CK_BBOOL)},
   {CKA_ENCRYPT,           &bCKA_Encrypt,       sizeof(CK_BBOOL)},
   {CKA_WRAP,              &bCKA_Wrap,          sizeof(CK_BBOOL)},
   };

   /* get and display generic public key attributes */
   retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubTemplate, DIM(pubTemplate));
   printf("Verify=%s\n", P11Util_DisplayBooleanName(bCKA_Verify));
   printf("Encrypt=%s\n", P11Util_DisplayBooleanName(bCKA_Encrypt));
   printf("Wrap=%s\n", P11Util_DisplayBooleanName(bCKA_Wrap));

   switch (skeyType)
   {
      // ecc keys
   case CKK_ECDSA:
   case CKK_SM2:
   case CKK_EC_EDWARDS:
   case CKK_EC_EDWARDS_OLD:
   case CKK_EC_MONTGOMERY:
   case CKK_EC_MONTGOMERY_OLD:
   {
      // if ecdsa public
      CK_ATTRIBUTE pubEcdsaTemplate[] = {
         {CKA_ECDSA_PARAMS,      &pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID],        MAX_COMPONENT_SIZE},
         {CKA_EC_POINT,          &pTempBuffer[TEMP_BUFFER_OFFSET_ECPUBKEY],      MAX_COMPONENT_SIZE},
      };

      /* get and display ECDSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubEcdsaTemplate, DIM(pubEcdsaTemplate));
      str_DisplayByteArraytoString("CurveOID=", &pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID], pubEcdsaTemplate[0].usValueLen);
      P11Util_DisplayOIDName(&pTempBuffer[TEMP_BUFFER_OFFSET_EC_OID], (CK_BYTE)pubEcdsaTemplate[0].usValueLen);
      str_DisplayByteArraytoString("PublicPoint=", &pTempBuffer[TEMP_BUFFER_OFFSET_ECPUBKEY], pubEcdsaTemplate[1].usValueLen);
      break;

   }
      // if rsa public
   case CKK_RSA:
   {
      CK_ATTRIBUTE pubRsaTemplate[] = {
         {CKA_MODULUS,           &pTempBuffer[TEMP_BUFFER_OFFSET_MODULUS],    MAX_COMPONENT_SIZE},
         {CKA_PUBLIC_EXPONENT,   &pTempBuffer[TEMP_BUFFER_OFFSET_PUBEXP],     MAX_COMPONENT_SIZE},
         {CKA_MODULUS_BITS,      &skeySize,           sizeof(CK_LONG)},
      };

      /* get and display RSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubRsaTemplate, DIM(pubRsaTemplate));
      printf("ModulusSize=%i\n", skeySize);
      str_DisplayByteArraytoString("Modulus=", &pTempBuffer[TEMP_BUFFER_OFFSET_MODULUS], pubRsaTemplate[0].usValueLen);
      str_DisplayByteArraytoString("PublicExpnonant=", &pTempBuffer[TEMP_BUFFER_OFFSET_PUBEXP], pubRsaTemplate[1].usValueLen);
      break;
   }
   // if dh public
   case CKK_DH:
   case CKK_X9_42_DH:
   case CKK_DSA:
   {
      CK_ATTRIBUTE pubDHTemplate[] = {
         {CKA_PRIME,          &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME],      MAX_COMPONENT_SIZE},
         {CKA_BASE,           &pTempBuffer[TEMP_BUFFER_OFFSET_BASE],       MAX_COMPONENT_SIZE},
         {CKA_VALUE,          &pTempBuffer[TEMP_BUFFER_OFFSET_PUBKEY],     MAX_COMPONENT_SIZE},
         {CKA_SUBPRIME,       &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME],   MAX_COMPONENT_SIZE},
      };

      /* get and display dh domain key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubDHTemplate, 3);

      // if x9 42 key, get the sub prime
      if ((skeyType == CKK_X9_42_DH) || (skeyType == CKK_DSA))
      {
         // get and display the subprime
         retCode = P11Functions->C_GetAttributeValue(hSession, Handle, &pubDHTemplate[3], 1);
      }
      printf("KeySize=%i\n", pubDHTemplate[0].usValueLen << 3);
      str_DisplayByteArraytoString("Prime=", &pTempBuffer[TEMP_BUFFER_OFFSET_PRIME], pubDHTemplate[0].usValueLen);
      printf("\n");
      str_DisplayByteArraytoString("Base=", &pTempBuffer[TEMP_BUFFER_OFFSET_BASE], pubDHTemplate[1].usValueLen);
      printf("\n");
      if ((skeyType == CKK_X9_42_DH) || (skeyType == CKK_DSA))
      {
         str_DisplayByteArraytoString("SubPrime=", &pTempBuffer[TEMP_BUFFER_OFFSET_SUBPRIME], pubDHTemplate[3].usValueLen);
         printf("\n");
      }
      str_DisplayByteArraytoString("PublicKey=", &pTempBuffer[TEMP_BUFFER_OFFSET_PUBKEY], pubDHTemplate[2].usValueLen);
      break;
   }
   // if ml dsa key
   case CKK_ML_DSA:
   {
      P11_ML_DSA_KEY * sML_DSA_Key;
      CK_ATTRIBUTE pubMLDSATemplate[] = {
               {CKA_PARAMETER_SET,     &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PARAM],      sizeof(CK_ML_DSA_PARAMETER_SET_TYPE)},
               {CKA_VALUE,             &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_VALUE],      MAX_COMPONENT_PQC_SIZE},
 //              {CKA_PUBLIC_KEY_INFO,   &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PK_INFO],    MAX_COMPONENT_PQC_SIZE},

      };

      /* get and display ML DSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubMLDSATemplate, DIM(pubMLDSATemplate));

      // get parameter set
      sML_DSA_Key = P11Util_GetML_DSA_ParameterFromParameterSet(*(CK_ML_DSA_PARAMETER_SET_TYPE *)(pubMLDSATemplate[0].pValue));

      printf("KeySize=%i\n", sML_DSA_Key->sPublicKeySize);
      printf("ParameterSet=%s (0x%08X)\n", sML_DSA_Key->sName, sML_DSA_Key->uML_DSA_Parameter_Set);

 //     str_DisplayByteArraytoString("PublicKeyInfo=", &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_PK_INFO], pubMLDSATemplate[2].usValueLen);
 //     printf("\n");
      str_DisplayByteArraytoString("PublicKey=", &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_VALUE], pubMLDSATemplate[1].usValueLen);
      break;
      
   }

   // if ml KEM key
   case CKK_ML_KEM:
   {
      P11_ML_KEM_KEY* sML_KEM_Key;
      CK_BBOOL             bCKA_Encapsulate = CK_FALSE;
      CK_ATTRIBUTE pubMLKEMTemplate[] = {
               {CKA_ENCAPSULATE,       &bCKA_Encapsulate,                                 sizeof(CK_BBOOL)},
               {CKA_PARAMETER_SET,     &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PARAM],      sizeof(CK_ML_KEM_PARAMETER_SET_TYPE)},
               {CKA_VALUE,             &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_VALUE],      MAX_COMPONENT_PQC_SIZE},
               //{CKA_PUBLIC_KEY_INFO,   &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PK_INFO],    MAX_COMPONENT_PQC_SIZE},

      };

      /* get and display ML DSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubMLKEMTemplate, DIM(pubMLKEMTemplate));

      // display CKA_ENCAPSULATE
      printf("Encapsulate=%s\n", P11Util_DisplayBooleanName(bCKA_Encapsulate));

      // get parameter set
      sML_KEM_Key = P11Util_GetML_KEM_ParameterFromParameterSet(*(CK_ML_KEM_PARAMETER_SET_TYPE*)(pubMLKEMTemplate[1].pValue));

      printf("KeySize=%i\n", sML_KEM_Key->sPublicKeySize);
      printf("ParameterSet=%s (0x%08X)\n", sML_KEM_Key->sName, sML_KEM_Key->uML_KEM_Parameter_Set);
      /*
      str_DisplayByteArraytoString("PublicKeyInfo=", &pTempBuffer[TEMP_BUFFER_OFFSET_MLKEM_PK_INFO], pubLMSTemplate[3].usValueLen);
      printf("\n");
      */
      str_DisplayByteArraytoString("PublicKey=", &pTempBuffer[TEMP_BUFFER_OFFSET_MLDSA_VALUE], pubMLKEMTemplate[2].usValueLen);

   }
      break;

   // if LMS and HSS keys
   case CKK_HSS:
   {
      CK_HSS_LEVELS  uHSS_level = 0;
      CK_LMS_TYPE    uLMS_Type = 0;
      CK_LMOTS_TYPE  uLMOTS_level = 0;

      CK_ATTRIBUTE pubHSSTemplate[] = {
            {CKA_HSS_LEVELS,           &uHSS_level,                                 sizeof(CK_HSS_LEVELS)},
            {CKA_HSS_LMS_TYPE,         &uLMS_Type,                                  sizeof(CK_LMS_TYPE)},
            {CKA_HSS_LMOTS_TYPE,       &uLMOTS_level,                               sizeof(CK_LMOTS_TYPE)},
            {CKA_VALUE,                &pTempBuffer[TEMP_BUFFER_OFFSET_HSS_PARAM],  TEMP_BUFFER_SIZE},
      };


      /* get and display ML DSA public key attributes */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, pubHSSTemplate, DIM(pubHSSTemplate));

      printf("HSSLevel=%i", uHSS_level);
      if (uHSS_level == 1)
      {
         printf(" (LMS Key)\n");
      }
      else
      {
         printf("\n");
      }
      
      printf("LMS-Type=%i (%s)\n", uLMS_Type, P11Util_GetLMSTypeName(uLMS_Type));
      printf("LMOTS-Type=%i (%s)\n", uLMOTS_level, P11Util_GetLMOTSTypeName(uLMOTS_level));


      str_DisplayByteArraytoString("PublicKey=", &pTempBuffer[TEMP_BUFFER_OFFSET_HSS_PARAM], pubHSSTemplate[3].usValueLen);


      break;
   }
   default:
      break;
   }

   // display proprietary key attributes
   P11_DisplayProprietaryKeyAttribute(Handle, CKO_PUBLIC_KEY);
}

/*
    FUNCTION:        CK_RV P11_GetAttributes(CK_OBJECT_HANDLE Handle)
*/
CK_BBOOL P11_GetAttributes(CK_OBJECT_HANDLE Handle)
{

   CK_RV                retCode = CKR_OK;
   CK_OBJECT_CLASS      sClass = 0;
   CK_KEY_TYPE          skeyType = 0;
   CK_LONG              skeySize = 0;
   CK_LONG              sObjectSize = 0;
   CK_BBOOL             bCKA_Token = CK_FALSE;
   CK_BBOOL             bCKA_Private = CK_FALSE;
   CK_BBOOL             bCKA_Sensitive = CK_FALSE;
   CK_BBOOL             bCKA_AlwaysSensitive = CK_FALSE;
   CK_BBOOL             bCKA_Local = CK_FALSE;
   CK_BBOOL             bCKA_Derive = CK_FALSE;
   CK_BBOOL             bCKA_Modifiable = CK_FALSE;
   CK_DATE              StartDate = { 0 };
   CK_DATE              EndDate = { 0 };

   CK_ATTRIBUTE sAttributeGeneric[] = {
   {CKA_CLASS,             &sClass,             sizeof(CK_OBJECT_CLASS)},
   {CKA_TOKEN,             &bCKA_Token,         sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &bCKA_Private,       sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &bCKA_Modifiable,    sizeof(CK_BBOOL)},
   {CKA_LABEL,             &pTempBuffer,        TEMP_BUFFER_SIZE}
   };

   do
   {
      // call this function. Required if slot is HA, otherwise getattribute return error. 
      retCode = P11Functions->C_FindObjectsInit(hSession, NULL, 0);

      // Get object attribute (CLASS and Label)
      pTempBuffer[0] = 0;
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGeneric, DIM(sAttributeGeneric));
      // in case of error, print the error

      if (retCode != CKR_OK)
      {

         // TODO : common function to get error
         if (retCode == CKR_OBJECT_HANDLE_INVALID)
         {
            printf("Object not found : CKR_OBJECT_HANDLE_INVALID \n");
         }
         else
         {
            printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));
         }
         break;
      }

      printf("\nThe list of attributes for handle %i are :\n\n", Handle);
      printf("Class=%s\n", P11Util_DisplayClassName(sClass));
      printf("Token=%s\n", P11Util_DisplayBooleanName(bCKA_Token));
      printf("Private=%s\n", P11Util_DisplayBooleanName(bCKA_Private));
      printf("Modifiable=%s\n", P11Util_DisplayBooleanName(bCKA_Modifiable));
      
      // Set the end of string to the end of buffer
      pTempBuffer[sAttributeGeneric[4].usValueLen] = 0;
      printf("Label=%s\n", pTempBuffer);

      // get and display object size
      sObjectSize = P11_GetObjectSize(Handle);
      printf("ObjectSize=%i bytes\n", sObjectSize);

      switch (sClass)
      {
      case CKO_PUBLIC_KEY:
      case CKO_PRIVATE_KEY:
      case CKO_SECRET_KEY:
      {
         CK_ATTRIBUTE sAttributeGenericKey[] = {
            {CKA_KEY_TYPE,          &skeyType,                                sizeof(CK_KEY_TYPE)},
            {CKA_START_DATE,        &StartDate,                               sizeof(CK_DATE)},
            {CKA_END_DATE,          &EndDate,                                 sizeof(CK_DATE)},
            {CKA_DERIVE,            &bCKA_Derive,                             sizeof(CK_BBOOL)},
            {CKA_LOCAL,             &bCKA_Local,                              sizeof(CK_BBOOL)},
            {CKA_ID,                &pTempBuffer[TEMP_BUFFER_OFFSET_CERT_1],  MAX_CERTIFICATE_SIZE},
         };

         /* get and display generic key attributes */
         pTempBuffer[0] = 0;
         retCode = P11Functions->C_GetAttributeValue(hSession, Handle, sAttributeGenericKey, DIM(sAttributeGenericKey));
         printf("KeyType=%s (0x%08X)\n", P11Util_DisplayKeyTypeName(skeyType), skeyType);

         // check if buffer too big
         if (sAttributeGenericKey[5].usValueLen >= MAX_CERTIFICATE_SIZE)
         {
            printf("id= Cannot print value, size too big, you can use readattribute command instead\n");
         }
         else
         {
            str_DisplayByteArraytoString("id=", pTempBuffer, sAttributeGenericKey[5].usValueLen);
         }
         P11Util_DisplayDate("StartDate=", &StartDate, sAttributeGenericKey[1].usValueLen);
         P11Util_DisplayDate("EndDate=", &EndDate, sAttributeGenericKey[2].usValueLen);
         printf("Local=%s\n", P11Util_DisplayBooleanName(bCKA_Local));
         printf("Derive=%s\n", P11Util_DisplayBooleanName(bCKA_Derive));

         // if public key
         if (sClass == CKO_PUBLIC_KEY)
         {
            P11_DisplayPublicKey(Handle, skeyType);
         }
         // if private key
         else if (sClass == CKO_PRIVATE_KEY)
         {
            P11_DisplayPrivateKey(Handle, skeyType);
         }
         // if secret key
         else if (sClass == CKO_SECRET_KEY)
         {
            P11_DisplaySecretKey(Handle, skeyType);
         }
         break;
      }
      // data object
      case CKO_DATA:
         P11_DisplayDataObject(Handle);
         break;
      // certificate object
      case CKO_CERTIFICATE:
         P11_DisplayCertificate(Handle);
         break;
      default:
         break;
      }

   } while (FALSE);

   return CK_FALSE;
}


/*
    FUNCTION:        CK_BBOOL P11_GetAttributesArray(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute, CK_CHAR_PTR * pArray, CK_ULONG_PTR pArrayLength)
*/
CK_BBOOL P11_GetAttributesArray(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute, CK_CHAR_PTR * pArray, CK_ULONG_PTR pArrayLength)
{
   CK_RV                retCode = CKR_GENERAL_ERROR;
   CK_ULONG             uExpectedAttrSize = 0;
   CK_ATTRIBUTE sAttribute[] = {
         {cAttribute,  NULL, 0},
   };

   do
   {
      /* get attributes size */
      retCode = P11Functions->C_GetAttributeValue(hSession, Handle, &sAttribute[0], 1);

      if (retCode == CKR_OK)
      {
         // get attribute size
         uExpectedAttrSize = sAttribute[0].usValueLen;

         // Allocate Buffer of the size of data
         *pArray = malloc(uExpectedAttrSize);

         // check if allocation is ok
         if (*pArray == NULL)
         {
            break;
         }

         sAttribute[0].pValue = *pArray;

         retCode = P11Functions->C_GetAttributeValue(hSession, Handle, &sAttribute[0], 1);

         if (retCode == CKR_OK)
         {
            // set the output size
            *pArrayLength = uExpectedAttrSize;
            return CK_TRUE;
         }

         // free memory
         free(*pArray);
         *pArray = NULL;
         *pArrayLength = 0;
      }

   } while (FALSE);

   printf("C_GetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_SetAttributeBoolean(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute, CK_BBOOL bValue)
*/
CK_BBOOL P11_SetAttributeBoolean(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute, CK_BBOOL bValue)
{
   CK_RV                retCode = CKR_OK;
   CK_ATTRIBUTE sAttribute[] = {
         {cAttribute,  &bValue, sizeof(CK_BBOOL)},
   };

   do
   {
      // Set attribute value
      retCode = P11Functions->C_SetAttributeValue(hSession, Handle, sAttribute, 1);

      if (retCode == CKR_OK)
      {
         return CK_TRUE;
      }
       printf("C_SetAttributeValue error code : %s \n", P11Util_DisplayErrorName(retCode));

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_SetAttributeArray(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE ctype)
*/
CK_BBOOL P11_SetAttributeArray(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute, CK_CHAR_PTR sStringValue, CK_ULONG uStringLength)
{
   CK_RV                retCode = CKR_OK;
   CK_ATTRIBUTE sAttribute[] = {
         {cAttribute,  &sStringValue[0], uStringLength},
   };

   do
   {
      if (sStringValue == NULL)
      {
         break;
      }

      printf("Updating attribute %s ... ", P11Util_DisplayAttributeName(cAttribute));

      // Set attribute value
      retCode = P11Functions->C_SetAttributeValue(hSession, Handle, sAttribute, 1);

      if (retCode == CKR_OK)
      {
         // display attribute updated
         printf("Success.\n");
         return CK_TRUE;
      }

      printf("Error \nC_SetAttributeValue Error code : %s \n", P11Util_DisplayErrorName(retCode));

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_SetAttributeString(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE ctype)
*/
CK_BBOOL P11_SetAttributeString(CK_OBJECT_HANDLE Handle, CK_ATTRIBUTE_TYPE cAttribute, CK_CHAR_PTR sStringValue)
{
   CK_ULONG uLength = 0;
   CK_RV                retCode = CKR_OK;

   if (sStringValue != NULL)
   {
      uLength = (CK_ULONG)strlen(sStringValue);
   }
   CK_ATTRIBUTE sAttribute[] = {
         {cAttribute,  &sStringValue[0], uLength},
   };

   do
   {
      printf("Updating attribute %s ... ", P11Util_DisplayAttributeName(cAttribute));

      // Set attribute value
      retCode = P11Functions->C_SetAttributeValue(hSession, Handle, sAttribute, 1);

      if (retCode == CKR_OK)
      {
         printf("Success. Value = %s\n", sStringValue);
         return CK_TRUE;
      }

      printf("Error \nC_SetAttributeValue Error code : %s \n", P11Util_DisplayErrorName(retCode));

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GenerateKey(P11_KEYGENTEMPLATE* sKeyTemplate, CK_OBJECT_HANDLE_PTR hKey, CK_BBOOL bDisplay)
*/
CK_BBOOL P11_GenerateKey(P11_KEYGENTEMPLATE* sKeyGenTemplate, CK_OBJECT_HANDLE_PTR hKey, CK_BBOOL bDisplay)
{
   CK_ULONG          u32labelsize = 0;
   CK_RV             retCode = CKR_GENERAL_ERROR;
   CK_OBJECT_HANDLE  hSymKey = 0;
   CK_MECHANISM      sKeygenMech = { 0 };
   CK_LONG           sSimTemplateSize = 16;

   if (sKeyGenTemplate->pKeyLabel != NULL)
   {
      u32labelsize = (CK_ULONG)strlen(sKeyGenTemplate->pKeyLabel);
   }

   // init with common attribute for all symetric keys
   CK_ATTRIBUTE SymKeyTemplate[17] = {
   {CKA_CLASS,             &sKeyGenTemplate->sClass,           sizeof(CK_OBJECT_CLASS)},
   {CKA_KEY_TYPE,          &sKeyGenTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
   {CKA_TOKEN,             &sKeyGenTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &sKeyGenTemplate->bCKA_Sensitive,   sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &sKeyGenTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
   {CKA_SIGN,              &sKeyGenTemplate->bCKA_Sign,        sizeof(CK_BBOOL)},
   {CKA_VERIFY,            &sKeyGenTemplate->bCKA_Verify,      sizeof(CK_BBOOL)},
   {CKA_ENCRYPT,           &sKeyGenTemplate->bCKA_Encrypt,     sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &sKeyGenTemplate->bCKA_Decrypt,     sizeof(CK_BBOOL)},
   {CKA_WRAP,              &sKeyGenTemplate->bCKA_Wrap,        sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &sKeyGenTemplate->bCKA_Unwrap,      sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &sKeyGenTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &sKeyGenTemplate->bCKA_Extractable, sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &sKeyGenTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
   {CKA_VALUE_LEN,         &sKeyGenTemplate->skeySize,         sizeof(CK_LONG) },
   {CKA_LABEL,             sKeyGenTemplate->pKeyLabel,         (CK_ULONG)u32labelsize},
   };

   // Check if CKA id is given in parameter
   if (sKeyGenTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      SymKeyTemplate[sSimTemplateSize].type = CKA_ID;
      SymKeyTemplate[sSimTemplateSize].pValue = sKeyGenTemplate->pCKA_ID;
      SymKeyTemplate[sSimTemplateSize].usValueLen = sKeyGenTemplate->uCKA_ID_Length;
      sSimTemplateSize++;
   }

   switch (sKeyGenTemplate->skeyType)
   {
   case CKK_AES:
      if ((sKeyGenTemplate->skeySize == AES_128_KEY_LENGTH) || (sKeyGenTemplate->skeySize == AES_192_KEY_LENGTH) || (sKeyGenTemplate->skeySize == AES_256_KEY_LENGTH))
      {
         // Build AES genkey mechanism
         sKeygenMech.mechanism = CKM_AES_KEY_GEN;
         break;
      }
      printf("Key size for AES must be 16, 24 or 32 bytes \n");
      return CK_FALSE;
   case CKK_DES:
      if (sKeyGenTemplate->skeySize == DES_KEY_LENGTH)
      {
         // Build DES genkey mechanism
         sKeygenMech.mechanism = CKM_DES_KEY_GEN;
         sKeyGenTemplate->skeyType = CKK_DES;
         break;
      }
      else if (sKeyGenTemplate->skeySize == DES2_KEY_LENGTH)
      {
         // Build DES genkey mechanism
         sKeygenMech.mechanism = CKM_DES2_KEY_GEN;
         sKeyGenTemplate->skeyType = CKK_DES2;
         break;
      }
      else if (sKeyGenTemplate->skeySize == DES3_KEY_LENGTH)
      {
         // Build DES genkey mechanism
         sKeygenMech.mechanism = CKM_DES3_KEY_GEN;
         sKeyGenTemplate->skeyType = CKK_DES3;
         break;
      }
      printf("Key size for DES must be 8, 16 or 24 bytes \n");
      return CK_FALSE;
   case CKK_GENERIC_SECRET:
      if ((sKeyGenTemplate->skeySize >= GENERIC_KEY_MINIMUM_LENGTH) || (sKeyGenTemplate->skeySize <= GENERIC_KEY__MAXIMUM_LENGTH))
      {
         // Build generic genkey mechanism
         sKeygenMech.mechanism = CKM_GENERIC_SECRET_KEY_GEN;
         break;
      }
      printf("Key size for generic key must be between 1 to 512 bytes\n");
      return CK_FALSE;
   case CKK_SM4:
      // Build SM4 genkey mechanism
      sKeygenMech.mechanism = CKM_SM4_KEY_GEN;
      break;

   default:
      printf("Invalid key gen request \n");
      return CK_FALSE;
   }

   // generate key
   retCode = P11Functions->C_GenerateKey(hSession,
      &sKeygenMech,
      SymKeyTemplate,
      sSimTemplateSize,
      &hSymKey);

   if (retCode == CKR_OK)
   {
      if (bDisplay == TRUE)
      {
         printf("Key successfully generated, handle is : %i, label is : %s \n", hSymKey, sKeyGenTemplate->pKeyLabel);
      }

      // if the handle pointer is not null, return the key handle value
      if (hKey != NULL)
      {
         *hKey = hSymKey;
      }

      return CK_TRUE;
   }

   printf("C_GenerateKey error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL P11_GenerateKeyPbe(P11_KEYGENTEMPLATE* sKeyTemplate, P11_PBE_ENC_PARAMS * pbkdf2, CK_BBOOL bDisplay)
*/
CK_BBOOL P11_GenerateKeyPbe(P11_KEYGENTEMPLATE* sKeyGenTemplate, CK_OBJECT_HANDLE_PTR hKey, P11_PBE_ENC_PARAMS * sPbe, CK_BBOOL bDisplay)
{
   CK_ULONG          u32labelsize = 0;
   CK_RV             retCode = CKR_GENERAL_ERROR;
   CK_OBJECT_HANDLE  hSymKey = 0;
   CK_MECHANISM      sKeygenMech = { 0 };
   CK_LONG           sSimTemplateSize = 16;

   if (sKeyGenTemplate->pKeyLabel != NULL)
   {
      u32labelsize = (CK_ULONG)strlen(sKeyGenTemplate->pKeyLabel);
   }

   // init with common attribute for all symetric keys
   CK_ATTRIBUTE SymKeyTemplate[17] = {
   {CKA_CLASS,             &sKeyGenTemplate->sClass,           sizeof(CK_OBJECT_CLASS)},
   {CKA_KEY_TYPE,          &sKeyGenTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
   {CKA_TOKEN,             &sKeyGenTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &sKeyGenTemplate->bCKA_Sensitive,   sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &sKeyGenTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
   {CKA_SIGN,              &sKeyGenTemplate->bCKA_Sign,        sizeof(CK_BBOOL)},
   {CKA_VERIFY,            &sKeyGenTemplate->bCKA_Verify,      sizeof(CK_BBOOL)},
   {CKA_ENCRYPT,           &sKeyGenTemplate->bCKA_Encrypt,     sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &sKeyGenTemplate->bCKA_Decrypt,     sizeof(CK_BBOOL)},
   {CKA_WRAP,              &sKeyGenTemplate->bCKA_Wrap,        sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &sKeyGenTemplate->bCKA_Unwrap,      sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &sKeyGenTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &sKeyGenTemplate->bCKA_Extractable, sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &sKeyGenTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
   {CKA_VALUE_LEN,         &sKeyGenTemplate->skeySize,         sizeof(CK_LONG) },
   {CKA_LABEL,             sKeyGenTemplate->pKeyLabel,         (CK_ULONG)u32labelsize},
   };

   // Check if CKA id is given in parameter
   if (sKeyGenTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      SymKeyTemplate[sSimTemplateSize].type = CKA_ID;
      SymKeyTemplate[sSimTemplateSize].pValue = sKeyGenTemplate->pCKA_ID;
      SymKeyTemplate[sSimTemplateSize].usValueLen = sKeyGenTemplate->uCKA_ID_Length;
      sSimTemplateSize++;
   }

   switch (sPbe->ckPbeMechType)
   {
   case CKM_PKCS5_PBKD2:
      sKeygenMech.mechanism = CKM_PKCS5_PBKD2;
      sKeygenMech.pParameter = (CK_ATTRIBUTE_PTR)&sPbe->pbkdf2.pbfkd2_param;
      sKeygenMech.usParameterLen = sizeof(sPbe->pbkdf2.pbfkd2_param);
      break;
   default:
      printf("P11_GenerateKeyPbe invalid PBE algorithm\n");
      return CK_FALSE;
   }

   // generate key
   retCode = P11Functions->C_GenerateKey(hSession,
      &sKeygenMech,
      SymKeyTemplate,
      sSimTemplateSize,
      &hSymKey);

   if (retCode == CKR_OK)
   {
      if (bDisplay == TRUE)
      {
         printf("Key successfully generated, handle is : %i, label is : %s \n", hSymKey, sKeyGenTemplate->pKeyLabel);
      }

      // if the handle pointer is not null, return the key handle value
      if (hKey != NULL)
      {
         *hKey = hSymKey;
      }

      return CK_TRUE;
   }


   printf("P11_GenerateKeyPbe error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}

/*
    FUNCTION:        CK_OBJECT_HANDLE P11_ImportClearSymetricKey(P11_UNWRAPTEMPLATE* sKeyTemplate, CK_CHAR_PTR pbClearKey, CK_ULONG lKeyLength)
*/
CK_OBJECT_HANDLE P11_ImportClearSymetricKey(P11_UNWRAPTEMPLATE* sKeyTemplate, CK_CHAR_PTR pbClearKey, CK_ULONG lKeyLength)
{
   CK_KEY_TYPE             cKeyType;
   CK_OBJECT_CLASS         cKeyClass;
   P11_ENCRYPT_TEMPLATE    sEncryptionTemplate = { 0 };
   P11_UNWRAPTEMPLATE      sUnWrapTemplate = { 0 };
   P11_ENCRYPTION_MECH     sEncryptionMech = { 0 };
   CK_CHAR_PTR             sWrapKey = NULL;
   CK_ULONG                sWrapKeyLength = 0;
   CK_OBJECT_HANDLE        hKey = 0;
   CK_OBJECT_HANDLE        hWrapKey = sKeyTemplate->hWrappingKey;

   do
   {

      cKeyType = P11_GetKeyType(hWrapKey);
      cKeyClass = P11_GetObjectClass(hWrapKey);

      // only import with AES wrap key is supported
      if (cKeyType != CKK_AES)
      {
         break;
      }

      // use tr31 wrapping key
      sEncryptionTemplate.hEncyptiontKey = hWrapKey;
      sEncryptionTemplate.sClass = cKeyClass;
      sEncryptionTemplate.skeyType = cKeyType;
      sEncryptionTemplate.sInputData = pbClearKey;
      sEncryptionTemplate.sInputDataLength = lKeyLength;
      sEncryptionMech.ckMechType = CKM_AES_KWP;
      sEncryptionTemplate.encryption_mech = &sEncryptionMech;
      if (P11_EncryptData(&sEncryptionTemplate, &sWrapKey, &sWrapKeyLength) == CK_FALSE)
      {
         break;
      }
      // clear the key buffer
      memset(pbClearKey, 0, lKeyLength);

      // import key in the HSM as session key
      sKeyTemplate->wrapmech = &sEncryptionMech;

      // import wrapped derived key
      if (P11_UnwrapPrivateSecretKey(sKeyTemplate, sWrapKey, sWrapKeyLength, &hKey) == CK_FALSE)
      {
         break;
      }

   } while (FALSE);

   if (sWrapKey != NULL)
   {
      // release the buffer
      free(sWrapKey);
   }

   sKeyTemplate->wrapmech = NULL;

   return hKey;
}

/*
    FUNCTION:        CK_OBJECT_HANDLE P11_GenerateAESWrapKey(CK_BBOOL bTokenKey, CK_LONG skeySize, CK_CHAR_PTR pLabel)
*/
CK_OBJECT_HANDLE P11_GenerateAESWrapKey(CK_BBOOL bTokenKey, CK_LONG skeySize, CK_CHAR_PTR pLabel)
{
   P11_KEYGENTEMPLATE sKeyGenTemplateWrapKey = { 0 };
   CK_OBJECT_HANDLE  hWrapKey = 0;

   // generate a AES 256 session wrap key (use to encrypt clear key value)
   sKeyGenTemplateWrapKey.bCKA_Token = bTokenKey;
   sKeyGenTemplateWrapKey.bCKA_Sensitive = CK_TRUE;
   sKeyGenTemplateWrapKey.bCKA_Private = CK_TRUE;
   sKeyGenTemplateWrapKey.bCKA_Encrypt = CK_TRUE;
   sKeyGenTemplateWrapKey.bCKA_Decrypt = CK_TRUE;
   sKeyGenTemplateWrapKey.bCKA_Wrap = CK_TRUE;
   sKeyGenTemplateWrapKey.bCKA_Unwrap = CK_TRUE;
   sKeyGenTemplateWrapKey.sClass = CKO_SECRET_KEY;
   sKeyGenTemplateWrapKey.skeyType = CKK_AES;
   sKeyGenTemplateWrapKey.skeySize = skeySize;
   sKeyGenTemplateWrapKey.pKeyLabel = pLabel;

   P11_GenerateKey(&sKeyGenTemplateWrapKey, &hWrapKey, CK_FALSE);

   return hWrapKey;

}


/*
    FUNCTION:        CK_BBOOL P11_GenerateKeyPair(P11_KEYGENTEMPLATE * sKeyTemplate)
*/
CK_BBOOL P11_GenerateKeyPair(P11_KEYGENTEMPLATE* sKeyGenTemplate, CK_OBJECT_HANDLE_PTR hPrivKey, CK_OBJECT_HANDLE_PTR hPubKey, CK_BBOOL bDisplay)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_OBJECT_HANDLE  hPrivateKey = 0;
   CK_OBJECT_HANDLE  hPublicKey = 0;
   CK_MECHANISM      sKeygenMech = { 0 };
   CK_BBOOL          bWrapEncrypt = CK_FALSE;
   CK_BBOOL          bSignVerify = CK_FALSE;
   CK_LONG PubTemplateSize = 7;     // Size until CKA_LABEL. Do not inlude encrypt and wrap. Do not work for some ecc based key
   CK_LONG PriTemplateSize = 9;    // Size until CKA_LABEL. Do not inlude decrypt and unwrap. Do not work for ecc based key

   // init with common attribute for all public key keys
   CK_ATTRIBUTE PubTemplate[20] = {
      {CKA_CLASS,             &sKeyGenTemplate->sClassPublic,     sizeof(CK_OBJECT_CLASS)},
      {CKA_KEY_TYPE,          &sKeyGenTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
      {CKA_TOKEN,             &sKeyGenTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
      {CKA_PRIVATE,           &sKeyGenTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
      {CKA_DERIVE,            &sKeyGenTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
      {CKA_MODIFIABLE,        &sKeyGenTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
      {CKA_LABEL,             sKeyGenTemplate->pKeyLabelPublic,   (CK_ULONG)strlen(sKeyGenTemplate->pKeyLabelPublic)},
   };

   // init with common attribute for all private key keys
   CK_ATTRIBUTE PriTemplate[20] = {
      {CKA_CLASS,             &sKeyGenTemplate->sClass,           sizeof(CK_OBJECT_CLASS)},
      {CKA_KEY_TYPE,          &sKeyGenTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
      {CKA_TOKEN,             &sKeyGenTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
      {CKA_SENSITIVE,         &sKeyGenTemplate->bCKA_Sensitive,   sizeof(CK_BBOOL)},
      {CKA_PRIVATE,           &sKeyGenTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
      {CKA_DERIVE,            &sKeyGenTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
      {CKA_EXTRACTABLE,       &sKeyGenTemplate->bCKA_Extractable, sizeof(CK_BBOOL)},
      {CKA_MODIFIABLE,        &sKeyGenTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
      {CKA_LABEL,             sKeyGenTemplate->pKeyLabelPrivate,  (CK_ULONG)strlen(sKeyGenTemplate->pKeyLabelPrivate)},
   };

   // Check if CKA id is given in parameter
   if (sKeyGenTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      PubTemplate[PubTemplateSize].type = CKA_ID;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pCKA_ID;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->uCKA_ID_Length;
      PubTemplateSize++;

      // push CKA id in PriTemplate
      PriTemplate[PriTemplateSize].type = CKA_ID;
      PriTemplate[PriTemplateSize].pValue = sKeyGenTemplate->pCKA_ID;
      PriTemplate[PriTemplateSize].usValueLen = sKeyGenTemplate->uCKA_ID_Length;
      PriTemplateSize++;
   }

   switch (sKeyGenTemplate->skeyType)
   {
   case CKK_DH:
      // Set prime
      PubTemplate[PubTemplateSize].type = CKA_PRIME;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pDHDomain->sPrime;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pDHDomain->uPrimeLength;
      PubTemplateSize++;

      // Set base
      PubTemplate[PubTemplateSize].type = CKA_BASE;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pDHDomain->sBase;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pDHDomain->uBaseLength;
      PubTemplateSize++;

      // set DH mecansim
      sKeygenMech.mechanism = sKeyGenTemplate->sKeyGenMech;

      if (sKeyGenTemplate->sKeyGenMech == CKM_X9_42_DH_KEY_PAIR_GEN)
      {
         // Set subprime
         PubTemplate[PubTemplateSize].type = CKA_SUBPRIME;
         PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pDHDomain->sSubPrime;
         PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pDHDomain->uSubPrimeLength;
         PubTemplateSize++;

         sKeyGenTemplate->skeyType = CKK_X9_42_DH;

      }
      break;
   case CKK_DSA:

      bSignVerify = CK_TRUE;

      // set ECDSA mecansim
      sKeygenMech.mechanism = CKM_DSA_KEY_PAIR_GEN;

      // Set prime
      PubTemplate[PubTemplateSize].type = CKA_PRIME;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pDSADomain->sPrime;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pDSADomain->uPrimeLength;
      PubTemplateSize++;

      // Set base
      PubTemplate[PubTemplateSize].type = CKA_BASE;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pDSADomain->sBase;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pDSADomain->uBaseLength;
      PubTemplateSize++;

      // Set sub prime
      PubTemplate[PubTemplateSize].type = CKA_SUBPRIME;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pDSADomain->sSubPrime;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pDSADomain->uSubPrimeLength;
      PubTemplateSize++;
      break;

   case CKK_RSA:
   {
      bWrapEncrypt = CK_TRUE;
      bSignVerify = CK_TRUE;
      // Set modulus length in bit
      PubTemplate[PubTemplateSize].type = CKA_MODULUS_BITS;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->skeySize;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_LONG);
      PubTemplateSize++;

      // Set public exponant
      PubTemplate[PubTemplateSize].type = CKA_PUBLIC_EXPONENT;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pKeyPublicExp->exp;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pKeyPublicExp->expLen;
      PubTemplateSize++;

      // set RSA mecansim
      sKeygenMech.mechanism = sKeyGenTemplate->sKeyGenMech;
      break;
   }
   case CKK_EC_EDWARDS:
   case CKK_EC_EDWARDS_OLD:
      bSignVerify = CK_TRUE;
      sKeygenMech.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;

      // check if selected curve is compatible with ECDSA
      if (sKeyGenTemplate->pECCurveOID->cktype != CKK_EC_EDWARDS)
      {
         printf("curve not compatible with EDDSA : %s", sKeyGenTemplate->pECCurveOID->sCurveName);
         return CK_FALSE;
      }

      // Set eddsa params
      PubTemplate[PubTemplateSize].type = CKA_EC_PARAMS;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pECCurveOID->oid;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pECCurveOID->oidLen;
      PubTemplateSize++;
      break;
   case CKK_SM2:
      bSignVerify = CK_TRUE;
      sKeygenMech.mechanism = CKM_SM2_KEY_PAIR_GEN;

      // check if selected curve is compatible with ECDSA
      if (sKeyGenTemplate->pECCurveOID->cktype != CKK_SM2)
      {
         printf("curve not compatible with SM2 : %s", sKeyGenTemplate->pECCurveOID->sCurveName);
         return CK_FALSE;
      }

      // Set SM2 params
      PubTemplate[PubTemplateSize].type = CKA_EC_PARAMS;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pECCurveOID->oid;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pECCurveOID->oidLen;
      PubTemplateSize++;
      break;

   case CKK_EC_MONTGOMERY:
   case CKK_EC_MONTGOMERY_OLD:
      sKeygenMech.mechanism = CKM_EC_MONTGOMERY_KEY_PAIR_GEN;

      // check if selected curve is compatible with ECDSA
      if (sKeyGenTemplate->pECCurveOID->cktype != CKK_EC_MONTGOMERY)
      {
         printf("curve not compatible with Montgomery : %s", sKeyGenTemplate->pECCurveOID->sCurveName);
         return CK_FALSE;
      }

      // Set eddsa params
      PubTemplate[PubTemplateSize].type = CKA_EC_PARAMS;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pECCurveOID->oid;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pECCurveOID->oidLen;
      PubTemplateSize++;
      break;
   case CKK_ECDSA :
   {
      bWrapEncrypt = CK_TRUE;
      bSignVerify = CK_TRUE;
      // set ECDSA mecansim
      sKeygenMech.mechanism = CKM_EC_KEY_PAIR_GEN;

      // check if selected curve is compatible with ECDSA
      if (sKeyGenTemplate->pECCurveOID->cktype != CKK_ECDSA)
      {
         printf("curve not compatible with ECDSA : %s", sKeyGenTemplate->pECCurveOID->sCurveName);
         return CK_FALSE;
      }
      // Set ecdsa params
      PubTemplate[PubTemplateSize].type = CKA_EC_PARAMS;
      PubTemplate[PubTemplateSize].pValue = sKeyGenTemplate->pECCurveOID->oid;
      PubTemplate[PubTemplateSize].usValueLen = sKeyGenTemplate->pECCurveOID->oidLen;
      PubTemplateSize++;
      break;
   }
   case CKK_ML_DSA:

      bSignVerify = CK_TRUE;
      sKeygenMech.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;

      // Set ml dsa params
      PubTemplate[PubTemplateSize].type = CKA_PARAMETER_SET;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->pML_DSA->uML_DSA_Parameter_Set;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_ML_DSA_PARAMETER_SET_TYPE);
      PubTemplateSize++;

      // force some attributes to false
      sKeyGenTemplate->bCKA_Derive = CK_FALSE;

      break;
    
   case CKK_ML_KEM:

      sKeygenMech.mechanism = CKM_ML_KEM_KEY_PAIR_GEN;

      // Set ml kem params
      PubTemplate[PubTemplateSize].type = CKA_PARAMETER_SET;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->pML_KEM->uML_KEM_Parameter_Set;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_ML_KEM_PARAMETER_SET_TYPE);
      PubTemplateSize++;

      // set encapsulate
      PubTemplate[PubTemplateSize].type = CKA_ENCAPSULATE;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->bCKA_Encapsulate;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;

      // set decapsulate
      PriTemplate[PriTemplateSize].type = CKA_DECAPSULATE;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->bCKA_Decapsulate;
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PriTemplateSize++;

      // force some attributes to false
      sKeyGenTemplate->bCKA_Derive = CK_FALSE;
      break;
   case CKK_HSS:

      bSignVerify = CK_TRUE;
      sKeygenMech.mechanism = CKM_HSS_KEY_PAIR_GEN;

      // Set hss level
      PriTemplate[PriTemplateSize].type = CKA_HSS_LEVELS;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->pHSS.uHSS_Levels;
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_HSS_LEVELS);
      PriTemplateSize++;

      // Set hss level
      PriTemplate[PriTemplateSize].type = CKA_HSS_LMS_TYPES;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->pHSS.uLmsType[0];
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_LMS_TYPE) * sKeyGenTemplate->pHSS.uHSS_Levels;
      PriTemplateSize++;

      // Set hss level
      PriTemplate[PriTemplateSize].type = CKA_HSS_LMOTS_TYPES;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->pHSS.uLmotsType[0];
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_LMOTS_TYPE) * sKeyGenTemplate->pHSS.uHSS_Levels;
      PriTemplateSize++;

      // LMS private not extratable on luna
      sKeyGenTemplate->bCKA_Extractable = CK_FALSE;
      break;

   default:
      printf("C_GenerateKey : invalid keytype : %i", sKeyGenTemplate->skeyType);
      return CK_FALSE;
   }

      // Check if key has encrypt or wrap capability
   if (bSignVerify == CK_TRUE)
   {
      // include CKA_VERIFY for public key
      PubTemplate[PubTemplateSize].type = CKA_VERIFY;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->bCKA_Verify;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;

      // include CKA_SIGN for public key
      PriTemplate[PriTemplateSize].type = CKA_SIGN;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->bCKA_Sign;
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PriTemplateSize++;
   }

   // Check if key has encrypt or wrap capability
   if (bWrapEncrypt == CK_TRUE)
   {
      // include CKA_ENCRYPT and CKA WRAP for public key
      PubTemplate[PubTemplateSize].type = CKA_ENCRYPT;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->bCKA_Encrypt;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;
      PubTemplate[PubTemplateSize].type = CKA_WRAP;
      PubTemplate[PubTemplateSize].pValue = &sKeyGenTemplate->bCKA_Wrap;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;

      // include CKA_DECRYPT and CKA CKA_UNWRAP for public key
      PriTemplate[PriTemplateSize].type = CKA_DECRYPT;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->bCKA_Decrypt;
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PriTemplateSize++;
      PriTemplate[PriTemplateSize].type = CKA_UNWRAP;
      PriTemplate[PriTemplateSize].pValue = &sKeyGenTemplate->bCKA_Unwrap;
      PriTemplate[PriTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PriTemplateSize++;
   }

   // generate keypair
   retCode = P11Functions->C_GenerateKeyPair(hSession,
      (CK_MECHANISM_PTR)&sKeygenMech,
      PubTemplate,
      PubTemplateSize,
      PriTemplate,
      PriTemplateSize,
      &hPublicKey,
      &hPrivateKey);

   if (retCode == CKR_OK)
   {
      if (bDisplay == CK_TRUE)
      {
         printf("Key pair successfully generated, private key handle : %i, public key handle : %i \n", hPrivateKey, hPublicKey);
      }

      if (hPrivKey != NULL)
      {
         *hPrivKey = hPrivateKey;
      }

      if (hPubKey != NULL)
      {
         *hPubKey = hPublicKey;
      }

      return CK_TRUE;
   }

   printf("C_GenerateKeyPair error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}


/*
    FUNCTION:        CK_BBOOL P11_CreateDO(P11_DOTEMPLATE* sDOTemplate)
*/
CK_BBOOL P11_CreateDO(P11_DOTEMPLATE* sDOTemplate)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_OBJECT_CLASS   cDO = CKO_DATA;
   CK_OBJECT_HANDLE  hDataObject;
   CK_ULONG          uAppLength = 0;

   if (sDOTemplate->pApplication != NULL)
   {
      uAppLength = (CK_ULONG)strlen(sDOTemplate->pApplication);
   }

   CK_ATTRIBUTE DOTemplate[20] = {
      {CKA_CLASS,             &cDO,                            sizeof(CK_OBJECT_CLASS)},
      {CKA_TOKEN,             &sDOTemplate->bCKA_Token,        sizeof(CK_BBOOL)},
      {CKA_PRIVATE,           &sDOTemplate->bCKA_Private,      sizeof(CK_BBOOL)},
      {CKA_MODIFIABLE,        &sDOTemplate->bCKA_Modifiable,   sizeof(CK_BBOOL)},
      {CKA_LABEL,             sDOTemplate->pLabel,             (CK_ULONG)strlen(sDOTemplate->pLabel)},
      {CKA_APPLICATION ,      sDOTemplate->pApplication,       uAppLength},
      {CKA_VALUE,             sDOTemplate->pValue,             (CK_ULONG)sDOTemplate->upValueLength},
   };

   // create DO
   retCode = P11Functions->C_CreateObject(hSession,
      DOTemplate,
      DIM(DOTemplate),
      &hDataObject);

   if (retCode == CKR_OK)
   {
      printf("Data Object successfully generated, handle value is %i,\n", hDataObject);
      return CK_TRUE;
   }

   printf("C_CreateObject error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}

static CK_BBOOL P11_ProbeGcmIv(CK_ULONG_PTR puHsmIvLength, CK_BBOOL* pbEmptyIv);
static void P11_SetEmptyGcmIv(P11_ENCRYPTION_MECH* encryption_mech);
static void P11_TakeHsmGcmIv(P11_ENCRYPTION_MECH* encryption_mech, CK_BYTE_PTR pData, CK_ULONG_PTR pDataLength, CK_ULONG uIvLength);

/*
    FUNCTION:        CK_BBOOL P11_WrapPrivateSecretKey(P11_WRAPTEMPLATE* sWrapTemplate,  CK_BYTE_PTR   pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen)
*/
CK_BBOOL P11_WrapPrivateSecretKey(P11_WRAPTEMPLATE* sWrapTemplate, CK_BYTE_PTR   pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      swrapMech = { 0 };
   CK_ULONG          uHsmIvLength = 0;
   CK_BBOOL          bEmptyIv = CK_FALSE;

   // The wrapped key cannot be unwrapped without the IV, find first if the HSM generates it
   if (sWrapTemplate->wrap_key_mech->ckMechType == CKM_AES_GCM)
   {
      if (P11_ProbeGcmIv(&uHsmIvLength, &bEmptyIv) == CK_FALSE)
      {
         printf("C_WrapKey : cannot find how the HSM handles the AES GCM IV\n");
         return CK_FALSE;
      }
      if ((bEmptyIv == CK_TRUE) && (sWrapTemplate->wrap_key_mech->bAutoIv == CK_TRUE))
      {
         P11_SetEmptyGcmIv(sWrapTemplate->wrap_key_mech);
      }
   }

   if (P11_BuildCKEncMecanism(sWrapTemplate->wrap_key_mech, &swrapMech) == CK_FALSE)
   {
      return CK_FALSE;
   }

   // unwrap the key
   retCode = P11Functions->C_WrapKey(hSession, &swrapMech, sWrapTemplate->hWrappingKey, sWrapTemplate->hKeyToExport, pWrappedKey, pulWrappedKeyLen);

   // check if successfull
   if (retCode == CKR_OK)
   {
      // get the IV added by the HSM at the end of the wrapped key
      if ((uHsmIvLength != 0) && (*pulWrappedKeyLen > uHsmIvLength))
      {
         P11_TakeHsmGcmIv(sWrapTemplate->wrap_key_mech, pWrappedKey, pulWrappedKeyLen, uHsmIvLength);
      }
      return CK_TRUE;
   }

   printf("C_WrapKey error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}

/*
    FUNCTION:       CK_BBOOL P11_UnwrapPrivateSecretKey(P11_UNWRAPTEMPLATE* sImportPublicKeyTemplate, CK_CHAR_PTR pWrappedKey, CK_LONG pulWrappedKeyLen)
*/
CK_BBOOL P11_UnwrapPrivateSecretKey(P11_UNWRAPTEMPLATE* sUnWrapTemplate, CK_CHAR_PTR pWrappedKey, CK_LONG pulWrappedKeyLen, CK_OBJECT_HANDLE * hKey)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      swrapMech = { 0 };
   CK_ATTRIBUTE_PTR  KeyTemplate;
   CK_OBJECT_HANDLE  hUnwrappedKey = 0;
   CK_ULONG          templatesize = 0;
   CK_ULONG          symtemplatesize = 15;
   CK_ULONG          privtemplatesize = 10;
   CK_ULONG          uTagLength = 0;
   CK_LONG           uGcmKeyLength = 0;

   CK_ATTRIBUTE SymKeyTemplate[20] = {
   {CKA_CLASS,             &sUnWrapTemplate->sClass,           sizeof(CK_OBJECT_CLASS)},
   {CKA_KEY_TYPE,          &sUnWrapTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
   {CKA_TOKEN,             &sUnWrapTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &sUnWrapTemplate->bCKA_Sensitive,   sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &sUnWrapTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
   {CKA_ENCRYPT,           &sUnWrapTemplate->bCKA_Encrypt,     sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &sUnWrapTemplate->bCKA_Decrypt,     sizeof(CK_BBOOL)},
   {CKA_SIGN,              &sUnWrapTemplate->bCKA_Sign,        sizeof(CK_BBOOL)},
   {CKA_VERIFY,            &sUnWrapTemplate->bCKA_Verify,      sizeof(CK_BBOOL)},
   {CKA_WRAP,              &sUnWrapTemplate->bCKA_Wrap,        sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &sUnWrapTemplate->bCKA_Unwrap,      sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &sUnWrapTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &sUnWrapTemplate->bCKA_Extractable, sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &sUnWrapTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
   {CKA_LABEL,             sUnWrapTemplate->pKeyLabel,         (CK_ULONG)strlen(sUnWrapTemplate->pKeyLabel)},
   };

   CK_ATTRIBUTE PriTemplate[20] = {
   {CKA_CLASS,             &sUnWrapTemplate->sClass,           sizeof(CK_OBJECT_CLASS)},
   {CKA_KEY_TYPE,          &sUnWrapTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
   {CKA_TOKEN,             &sUnWrapTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &sUnWrapTemplate->bCKA_Sensitive,   sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &sUnWrapTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
   {CKA_SIGN,              &sUnWrapTemplate->bCKA_Sign,        sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &sUnWrapTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &sUnWrapTemplate->bCKA_Extractable, sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &sUnWrapTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
   {CKA_LABEL,             sUnWrapTemplate->pKeyLabel,         (CK_ULONG)strlen(sUnWrapTemplate->pKeyLabel)},
   };

   // Check if CKA id is given in parameter
   if (sUnWrapTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      SymKeyTemplate[symtemplatesize].type = CKA_ID;
      SymKeyTemplate[symtemplatesize].pValue = sUnWrapTemplate->pCKA_ID;
      SymKeyTemplate[symtemplatesize].usValueLen = sUnWrapTemplate->uCKA_ID_Length;
      symtemplatesize++;

      // push CKA id in PriTemplate
      PriTemplate[privtemplatesize].type = CKA_ID;
      PriTemplate[privtemplatesize].pValue = sUnWrapTemplate->pCKA_ID;
      PriTemplate[privtemplatesize].usValueLen = sUnWrapTemplate->uCKA_ID_Length;
      privtemplatesize++;
   }

   // Check if key size is given in parameter
   if (sUnWrapTemplate->skeySize != 0)
   {
      // push CKA_VALUE_LEN in sym template
      SymKeyTemplate[symtemplatesize].type = CKA_VALUE_LEN;
      SymKeyTemplate[symtemplatesize].pValue = &sUnWrapTemplate->skeySize;
      SymKeyTemplate[symtemplatesize].usValueLen = sizeof(CK_LONG);
      symtemplatesize++;

      // push CKA_VALUE_LEN id in PriTemplate
      PriTemplate[privtemplatesize].type = CKA_VALUE_LEN;
      PriTemplate[privtemplatesize].pValue = sUnWrapTemplate->pCKA_ID;
      PriTemplate[privtemplatesize].usValueLen = sUnWrapTemplate->uCKA_ID_Length;
      privtemplatesize++;
   }

   // With AES GCM, the HSM requires CKA_VALUE_LEN for a secret key. DES keys have no CKA_VALUE_LEN, their size is fixed
   if ((sUnWrapTemplate->wrapmech->ckMechType == CKM_AES_GCM) && (sUnWrapTemplate->sClass == CKO_SECRET_KEY) && (sUnWrapTemplate->skeySize == 0) &&
      (sUnWrapTemplate->skeyType != CKK_DES) && (sUnWrapTemplate->skeyType != CKK_DES2) && (sUnWrapTemplate->skeyType != CKK_DES3))
   {
      // the wrapped key is the key value (same size) and the tag
      uTagLength = sUnWrapTemplate->wrapmech->aes_gcm_param.ulTagBits >> 3;
      if ((CK_ULONG)pulWrappedKeyLen > uTagLength)
      {
         uGcmKeyLength = pulWrappedKeyLen - (CK_LONG)uTagLength;
         SymKeyTemplate[symtemplatesize].type = CKA_VALUE_LEN;
         SymKeyTemplate[symtemplatesize].pValue = &uGcmKeyLength;
         SymKeyTemplate[symtemplatesize].usValueLen = sizeof(CK_LONG);
         symtemplatesize++;
      }
   }

   if (sUnWrapTemplate->sClass == CKO_PRIVATE_KEY)
   {
      if ((sUnWrapTemplate->skeyType == CKK_RSA) || (sUnWrapTemplate->skeyType == CKK_ECDSA))
      {
         // include CKA_DECRYPT and CKA UNWRAP for rsa and ecdsa private key
         PriTemplate[privtemplatesize].type = CKA_DECRYPT;
         PriTemplate[privtemplatesize].pValue = &sUnWrapTemplate->bCKA_Decrypt;
         PriTemplate[privtemplatesize].usValueLen = sizeof(CK_BBOOL);
         privtemplatesize++;
         PriTemplate[privtemplatesize].type = CKA_UNWRAP;
         PriTemplate[privtemplatesize].pValue = &sUnWrapTemplate->bCKA_Unwrap;
         PriTemplate[privtemplatesize].usValueLen = sizeof(CK_BBOOL);
         privtemplatesize++;
      }

      // if ml kem key add the attribute CKA_DECAPSULATE
      if (sUnWrapTemplate->skeyType == CKK_ML_KEM)
      {
         // set decapsulate
         PriTemplate[privtemplatesize].type = CKA_DECAPSULATE;
         PriTemplate[privtemplatesize].pValue = &sUnWrapTemplate->bCKA_Decapsulate;
         PriTemplate[privtemplatesize].usValueLen = sizeof(CK_BBOOL);
         privtemplatesize++;
      }

      // use the private key attribute template
      KeyTemplate = PriTemplate;
      templatesize = privtemplatesize;
   }
   else
   {
      // use the secret key attribute template
      KeyTemplate = SymKeyTemplate;
      templatesize = symtemplatesize;
   }


   if (P11_BuildCKEncMecanism(sUnWrapTemplate->wrapmech, &swrapMech) == CK_FALSE)
   {
      return CK_FALSE;
   }
   
   // unwrap the key
   retCode = P11Functions->C_UnwrapKey(hSession,
      &swrapMech,
      sUnWrapTemplate->hWrappingKey,
      pWrappedKey,
      pulWrappedKeyLen,
      KeyTemplate,
      templatesize,
      &hUnwrappedKey);


   // check if successfull
   if (retCode == CKR_OK)
   {
      *hKey = hUnwrappedKey;
      //printf("Key successfully unwrapped: handle is : %i, label is : %s \n", hUnwrappedKey, sUnWrapTemplate->pKeyLabel);
      return CK_TRUE;
   }

   printf("C_UnwrapKey error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}


/*
    FUNCTION:       CK_BBOOL P11_CreatePublicKey(P11_UNWRAPTEMPLATE* sImportPublicKeyTemplate, PUBLIC_KEY* sPublicKey)
*/
CK_BBOOL P11_CreatePublicKey(P11_UNWRAPTEMPLATE* sImportPublicKeyTemplate, PUBLIC_KEY* sPublicKey)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_OBJECT_HANDLE  hPublicKey = 0;
   CK_LONG           PubTemplateSize = 8;     // Size until CKA_LABEL.
   CK_BBOOL          bWrapEncrypt = CK_FALSE;
   CK_BBOOL          bEncapsulate = CK_TRUE;
   P11_EDDSA_OID_CONVERT* eddsa_convert;

   // init with common attribute for all public key keys
   CK_ATTRIBUTE PubTemplate[20] = {
      {CKA_CLASS,             &sImportPublicKeyTemplate->sClass,           sizeof(CK_OBJECT_CLASS)},
      {CKA_KEY_TYPE,          &sImportPublicKeyTemplate->skeyType,         sizeof(CK_KEY_TYPE)},
      {CKA_TOKEN,             &sImportPublicKeyTemplate->bCKA_Token,       sizeof(CK_BBOOL)},
      {CKA_PRIVATE,           &sImportPublicKeyTemplate->bCKA_Private,     sizeof(CK_BBOOL)},
      {CKA_VERIFY,            &sImportPublicKeyTemplate->bCKA_Verify,      sizeof(CK_BBOOL)},
      {CKA_DERIVE,            &sImportPublicKeyTemplate->bCKA_Derive,      sizeof(CK_BBOOL)},
      {CKA_MODIFIABLE,        &sImportPublicKeyTemplate->bCKA_Modifiable,  sizeof(CK_BBOOL)},
      {CKA_LABEL,             sImportPublicKeyTemplate->pKeyLabel,         (CK_ULONG)strlen(sImportPublicKeyTemplate->pKeyLabel)},
   };

   // Check if CKA id is given in paramter
   if (sImportPublicKeyTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      PubTemplate[PubTemplateSize].type = CKA_ID;
      PubTemplate[PubTemplateSize].pValue = sImportPublicKeyTemplate->pCKA_ID;
      PubTemplate[PubTemplateSize].usValueLen = sImportPublicKeyTemplate->uCKA_ID_Length;
      PubTemplateSize++;
   }

   // check key type
   switch (sImportPublicKeyTemplate->skeyType)
   {
   case CKK_RSA:
   {
      // set wrap encrypt capability
      bWrapEncrypt = CK_TRUE;

      // Set modulus length in bit
      PubTemplate[PubTemplateSize].type = CKA_MODULUS;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sRsaPublicKey.sModulus;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sRsaPublicKey.uModulusLength;
      PubTemplateSize++;

      // Set public exponant
      PubTemplate[PubTemplateSize].type = CKA_PUBLIC_EXPONENT;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sRsaPublicKey.sExponent;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sRsaPublicKey.uExponentLength;
      PubTemplateSize++;
      break;
   }
   case CKK_DH:
   case CKK_X9_42_DH:
      if (sPublicKey->sDsaPublicKey.sDomain.bIsSubPrime == CK_TRUE)
      {
         sImportPublicKeyTemplate->skeyType = CKK_X9_42_DH;
      }
   case CKK_DSA:
   {
      // Set prime
      PubTemplate[PubTemplateSize].type = CKA_PRIME;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sDsaPublicKey.sDomain.sPrime;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sDsaPublicKey.sDomain.uPrimeLength;
      PubTemplateSize++;

      // Set sub prime
      if (sPublicKey->sDsaPublicKey.sDomain.bIsSubPrime == CK_TRUE)
      {  
         PubTemplate[PubTemplateSize].type = CKA_SUBPRIME;
         PubTemplate[PubTemplateSize].pValue = sPublicKey->sDsaPublicKey.sDomain.sSubPrime;
         PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sDsaPublicKey.sDomain.uSubPrimeLength;
         PubTemplateSize++;
      }

      // Set base
      PubTemplate[PubTemplateSize].type = CKA_BASE;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sDsaPublicKey.sDomain.sBase;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sDsaPublicKey.sDomain.uBaseLength;
      PubTemplateSize++;

      // Set public key
      PubTemplate[PubTemplateSize].type = CKA_VALUE;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sDsaPublicKey.sPublicKey;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sDsaPublicKey.uPublicKeyLength;
      PubTemplateSize++;
      break;
   }

   case CKK_EC_EDWARDS:
   case CKK_EC_MONTGOMERY:
   case CKK_EC_EDWARDS_OLD:
   case CKK_EC_MONTGOMERY_OLD:
      // Warning : the oid of the eddsa publicKeyInfo contain oid such as 1.3.101.112 curveEd25519
      // hsm requires oid  	1.3.6.1.4.1.11591.15.1 for Ed25519. In such case need to convert oid
      eddsa_convert = P11Util_EddsaConvertOidStd(sPublicKey->sEcPublicKey.sOid, sPublicKey->sEcPublicKey.uOidSize);
      if (eddsa_convert == NULL)
      {
         printf("C_CreateObject : invalid OID");
         return CK_FALSE;
      }
      // change oid with oid suported by Luna
      sPublicKey->sEcPublicKey.sOid = eddsa_convert->sOidHSM;
      sPublicKey->sEcPublicKey.uOidSize = eddsa_convert->uOidLengthHSM;
   case CKK_SM2:
   case CKK_ECDSA:
   {
      // Set ecdsa params
      PubTemplate[PubTemplateSize].type = CKA_ECDSA_PARAMS;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sEcPublicKey.sOid;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sEcPublicKey.uOidSize;
      PubTemplateSize++;

      // TODO : why HSM requires public point to be encapsulated in a TLV with TAG 04 ???
      // Why just not take the public key in uncompressed format
      asn1_Build_Init();
      asn1_Build_tlv(0x04, sPublicKey->sEcPublicKey.sPublicPoint, sPublicKey->sEcPublicKey.uPublicPointLength);
      if (asn1_Build_IsOk() != CK_TRUE)
      {
         printf("C_CreateObject : public point is too long\n");
         return CK_FALSE;
      }

      PubTemplate[PubTemplateSize].type = CKA_EC_POINT;
      PubTemplate[PubTemplateSize].pValue = asn1_BuildGetBuffer();
      PubTemplate[PubTemplateSize].usValueLen = asn1_GetBufferSize();
      PubTemplateSize++;
      break;
   }
   case CKK_ML_DSA:
   {
      // Set public key value
      PubTemplate[PubTemplateSize].type = CKA_VALUE;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sMlDsaPublicKey.sPublicKey;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sMlDsaPublicKey.uPublicKeyLength;
      PubTemplateSize++;

      // Set parameter set
      PubTemplate[PubTemplateSize].type = CKA_PARAMETER_SET;
      PubTemplate[PubTemplateSize].pValue = &sPublicKey->sMlDsaPublicKey.uML_DSA_Parameter_Set;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_ML_DSA_PARAMETER_SET_TYPE);
      PubTemplateSize++;
      break;
   }
   case CKK_ML_KEM:
   {
      // Set public key value
      PubTemplate[PubTemplateSize].type = CKA_VALUE;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sMlKemPublicKey.sPublicKey;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sMlKemPublicKey.uPublicKeyLength;
      PubTemplateSize++;

      // Set parameter set
      PubTemplate[PubTemplateSize].type = CKA_PARAMETER_SET;
      PubTemplate[PubTemplateSize].pValue = &sPublicKey->sMlKemPublicKey.uML_KEM_Parameter_Set;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_ML_KEM_PARAMETER_SET_TYPE);
      PubTemplateSize++;

      // set encapsulate
      PubTemplate[PubTemplateSize].type = CKA_ENCAPSULATE;
      PubTemplate[PubTemplateSize].pValue = &sImportPublicKeyTemplate->bCKA_Encapsulate;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;
      break;
   }
   case CKK_HSS:
   {
      // Set public key value
      PubTemplate[PubTemplateSize].type = CKA_HSS_LEVELS;
      PubTemplate[PubTemplateSize].pValue = &sPublicKey->sLmsPublicKey.uHSS_Levels;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_HSS_LEVELS);
      PubTemplateSize++;
      
      // Set public key value
      PubTemplate[PubTemplateSize].type = CKA_HSS_LMS_TYPE;
      PubTemplate[PubTemplateSize].pValue = &sPublicKey->sLmsPublicKey.uLmsType;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CKA_HSS_LMS_TYPE);
      PubTemplateSize++;

      // Set public key value
      PubTemplate[PubTemplateSize].type = CKA_HSS_LMOTS_TYPE;
      PubTemplate[PubTemplateSize].pValue = &sPublicKey->sLmsPublicKey.uLmotsType;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CKA_HSS_LMOTS_TYPE);
      PubTemplateSize++;

      // Set public key value
      PubTemplate[PubTemplateSize].type = CKA_VALUE;
      PubTemplate[PubTemplateSize].pValue = sPublicKey->sLmsPublicKey.sPublicKey;
      PubTemplate[PubTemplateSize].usValueLen = sPublicKey->sLmsPublicKey.uPublicKeyLength;
      PubTemplateSize++;

      sImportPublicKeyTemplate->bCKA_Derive = CK_FALSE;

      break;
   }
   default:
      printf("C_CreateObject : invalid keytype : %i", sImportPublicKeyTemplate->skeyType);
      return CK_FALSE;
   }

   // Check if key has encrypt or wrap capability
   if(bWrapEncrypt == CK_TRUE)
   {
      // include CKA_ENCRYPT and CKA WRAP for public key
      PubTemplate[PubTemplateSize].type = CKA_ENCRYPT;
      PubTemplate[PubTemplateSize].pValue = &sImportPublicKeyTemplate->bCKA_Encrypt;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;
      PubTemplate[PubTemplateSize].type = CKA_WRAP;
      PubTemplate[PubTemplateSize].pValue = &sImportPublicKeyTemplate->bCKA_Wrap;
      PubTemplate[PubTemplateSize].usValueLen = sizeof(CK_BBOOL);
      PubTemplateSize++;
   }

   // Create the key object
   retCode = P11Functions->C_CreateObject(hSession,
      PubTemplate,
      PubTemplateSize,
      &hPublicKey);

   // check if successfull
   if (retCode == CKR_OK)
   {
      printf("Public key successfully imported: handle is : %i, label is : %s \n", hPublicKey, sImportPublicKeyTemplate->pKeyLabel);
      return CK_TRUE;
   }

   printf("C_CreateObject error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}

/*
    FUNCTION:       static CK_RV P11_EncryptOnce(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR* pEncryptedData, CK_ULONG_PTR pEncryptedDataLength)
    On error, no buffer is returned
*/
static CK_RV P11_EncryptOnce(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR* pEncryptedData, CK_ULONG_PTR pEncryptedDataLength)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      sEncMech = { 0 };
   CK_ULONG          uExpectedEncryptionSize = 0;

   *pEncryptedData = NULL;
   *pEncryptedDataLength = 0;

   if (P11_BuildCKEncMecanism(sEncryptTemplate->encryption_mech, &sEncMech) == CK_FALSE)
   {
      return CKR_MECHANISM_PARAM_INVALID;
   }

   // Call Encryption init fonction
   retCode = P11Functions->C_EncryptInit(hSession, &sEncMech, sEncryptTemplate->hEncyptiontKey);
   if (retCode != CKR_OK)
   {
      return retCode;
   }

   // Call Encryption Fonction to get the size of encrypted data
   retCode = P11Functions->C_Encrypt(hSession, sEncryptTemplate->sInputData, sEncryptTemplate->sInputDataLength, NULL, &uExpectedEncryptionSize);
   if (retCode != CKR_OK)
   {
      return retCode;
   }

   // Allocate Buffer of the size of data
   *pEncryptedData = malloc(uExpectedEncryptionSize);

   // check if allocation is ok
   if (*pEncryptedData == NULL)
   {
      return CKR_HOST_MEMORY;
   }

   *pEncryptedDataLength = uExpectedEncryptionSize;
   // Call Encryption Fonction
   retCode = P11Functions->C_Encrypt(hSession, sEncryptTemplate->sInputData, sEncryptTemplate->sInputDataLength, *pEncryptedData, pEncryptedDataLength);
   if (retCode != CKR_OK)
   {
      // if error here, must release allocated memory.
      free(*pEncryptedData);
      *pEncryptedData = NULL;
      *pEncryptedDataLength = 0;
   }

   return retCode;
}

/*
    FUNCTION:       static void P11_SetEmptyGcmIv(P11_ENCRYPTION_MECH* encryption_mech)
    With an empty IV, the HSM generates the IV
*/
static void P11_SetEmptyGcmIv(P11_ENCRYPTION_MECH* encryption_mech)
{
   encryption_mech->aes_gcm_param.pIv = NULL;
   encryption_mech->aes_gcm_param.ulIvLen = 0;
   encryption_mech->aes_gcm_param.ulIvBits = 0;
}

/*
    FUNCTION:       static void P11_TakeHsmGcmIv(P11_ENCRYPTION_MECH* encryption_mech, CK_BYTE_PTR pData, CK_ULONG_PTR pDataLength, CK_ULONG uIvLength)
    Move the IV that the HSM added at the end of the data in the mechanism
*/
static void P11_TakeHsmGcmIv(P11_ENCRYPTION_MECH* encryption_mech, CK_BYTE_PTR pData, CK_ULONG_PTR pDataLength, CK_ULONG uIvLength)
{
   *pDataLength -= uIvLength;
   memcpy(encryption_mech->sIvBuffer, &pData[*pDataLength], uIvLength);
   encryption_mech->aes_gcm_param.pIv = encryption_mech->sIvBuffer;
   encryption_mech->aes_gcm_param.ulIvLen = uIvLength;
   encryption_mech->aes_gcm_param.ulIvBits = uIvLength << 3;
   encryption_mech->bHsmIv = CK_TRUE;
}

/*
    FUNCTION:       static CK_BBOOL P11_EncryptDataEx(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR* pEncryptedData, CK_ULONG_PTR pEncryptedDataLength, CK_BBOOL* pbEmptyIv)
*/
static CK_BBOOL P11_EncryptDataEx(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR* pEncryptedData, CK_ULONG_PTR pEncryptedDataLength, CK_BBOOL* pbEmptyIv)
{
   P11_ENCRYPTION_MECH* sMech = sEncryptTemplate->encryption_mech;
   CK_RV                retCode;
   CK_ULONG             uExpectedLength;
   CK_ULONG             uIvLength = 0;

   *pbEmptyIv = CK_FALSE;

   retCode = P11_EncryptOnce(sEncryptTemplate, pEncryptedData, pEncryptedDataLength);

   // In FIPS mode the HSM may refuse an IV that it did not generate. Let the HSM generate it, unless the user gave the IV
   if ((retCode != CKR_OK) && (sMech->ckMechType == CKM_AES_GCM) && (sMech->bAutoIv == CK_TRUE))
   {
      P11_SetEmptyGcmIv(sMech);
      *pbEmptyIv = CK_TRUE;
      retCode = P11_EncryptOnce(sEncryptTemplate, pEncryptedData, pEncryptedDataLength);
   }

   if (retCode != CKR_OK)
   {
      printf("C_Encrypt error code : %s \n", P11Util_DisplayErrorName(retCode));
      return CK_FALSE;
   }

   if (sMech->ckMechType == CKM_AES_GCM)
   {
      // the output is the encrypted data (same size as input) and the tag. If the HSM generated the IV, it is added at the end
      uExpectedLength = sEncryptTemplate->sInputDataLength + (sMech->aes_gcm_param.ulTagBits >> 3);
      if (*pEncryptedDataLength > uExpectedLength)
      {
         uIvLength = *pEncryptedDataLength - uExpectedLength;
      }

      // The data cannot be decrypted if the IV is not known, do not return it
      if (((uIvLength == 0) && (*pbEmptyIv == CK_TRUE)) ||
         ((uIvLength != 0) && ((uIvLength < AES_GCM_IV_MIN_LENGTH) || (uIvLength > AES_IV_LENGTH))))
      {
         printf("C_Encrypt : cannot find the IV generated by the HSM\n");
         free(*pEncryptedData);
         *pEncryptedData = NULL;
         *pEncryptedDataLength = 0;
         return CK_FALSE;
      }

      if (uIvLength != 0)
      {
         P11_TakeHsmGcmIv(sMech, *pEncryptedData, pEncryptedDataLength, uIvLength);
      }
   }

   return CK_TRUE;
}

/*
    FUNCTION:       CK_BBOOL P11_EncryptData(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR * pEncryptedData, CK_ULONG_PTR pEncryptedDataLength)
    On error, *pEncryptedData is NULL
*/
CK_BBOOL P11_EncryptData(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR * pEncryptedData, CK_ULONG_PTR pEncryptedDataLength)
{
   CK_BBOOL          bEmptyIv = CK_FALSE;

   return P11_EncryptDataEx(sEncryptTemplate, pEncryptedData, pEncryptedDataLength, &bEmptyIv);
}

/*
    FUNCTION:       static CK_BBOOL P11_ProbeGcmIv(CK_ULONG_PTR puHsmIvLength, CK_BBOOL* pbEmptyIv)
    Find if the HSM generates the AES GCM IV, by encrypting with a temporary key.
    The size of a wrapped private key is not known, so its IV cannot be found with the size as in P11_EncryptData
*/
static CK_BBOOL P11_ProbeGcmIv(CK_ULONG_PTR puHsmIvLength, CK_BBOOL* pbEmptyIv)
{
   P11_ENCRYPT_TEMPLATE    sTemplate = { 0 };
   P11_ENCRYPTION_MECH     sMech = { 0 };
   CK_CHAR                 sData[AES_BLOCK_LENGTH] = { 0 };
   CK_CHAR_PTR             sEncrypted = NULL;
   CK_ULONG                uEncryptedLength = 0;
   CK_BBOOL                bResult = CK_FALSE;

   *puHsmIvLength = 0;
   *pbEmptyIv = CK_FALSE;

   sMech.ckMechType = CKM_AES_GCM;
   sMech.aes_gcm_param.ulTagBits = AES_GCM_AUTH_TAG_LENGTH_96;
   if (P11_GenerateMechIv(&sMech) == CK_FALSE)
   {
      return CK_FALSE;
   }

   sTemplate.hEncyptiontKey = P11_GenerateAESWrapKey(CK_FALSE, AES_256_KEY_LENGTH, "AES_GCM_IV_PROBE");
   if (sTemplate.hEncyptiontKey == 0)
   {
      return CK_FALSE;
   }
   sTemplate.sClass = CKO_SECRET_KEY;
   sTemplate.skeyType = CKK_AES;
   sTemplate.encryption_mech = &sMech;
   sTemplate.sInputData = sData;
   sTemplate.sInputDataLength = sizeof(sData);

   bResult = P11_EncryptDataEx(&sTemplate, &sEncrypted, &uEncryptedLength, pbEmptyIv);
   if (bResult == CK_TRUE)
   {
      free(sEncrypted);
      if (sMech.bHsmIv == CK_TRUE)
      {
         *puHsmIvLength = sMech.aes_gcm_param.ulIvLen;
      }
   }

   P11_DeleteObject(sTemplate.hEncyptiontKey);
   return bResult;
}

/*
    FUNCTION:       CK_BBOOL P11_DecryptData(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR* pDecryptedData, CK_ULONG_PTR pDecryptedDataLength)
*/
CK_BBOOL P11_DecryptData(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR* pDecryptedData, CK_ULONG_PTR pDecryptedDataLength)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      sEncMech = { 0 };
   CK_ULONG          uExpectedDecryptionSize = 0;

   *pDecryptedData = NULL;
   *pDecryptedDataLength = 0;

   do
   {

      if (P11_BuildCKEncMecanism(sEncryptTemplate->encryption_mech, &sEncMech) == CK_FALSE)
      {
         break;
      }

      // Call Encryption init fonction
      retCode = P11Functions->C_DecryptInit(hSession, &sEncMech, sEncryptTemplate->hEncyptiontKey);
      if (retCode != CKR_OK)
      {
         printf("C_DecryptInit error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      /*
      // Call Encryption Fonction to get the size of encrypted data
      retCode = P11Functions->C_Decrypt(hSession, sEncryptTemplate->sInputData, sEncryptTemplate->sInputDataLength, NULL, &uExpectedDecryptionSize);
      if (retCode != CKR_OK)
      {
         break;
      }
      */
      // Allocate Buffer of the size of input data. Decrypt data will always be smaller
      *pDecryptedData = malloc(sEncryptTemplate->sInputDataLength);

      // check if allocation is ok
      if (*pDecryptedData == NULL)
      {
         break;
      }

      *pDecryptedDataLength = sEncryptTemplate->sInputDataLength;
      // Call Encryption Fonction
      retCode = P11Functions->C_Decrypt(hSession, sEncryptTemplate->sInputData, sEncryptTemplate->sInputDataLength, *pDecryptedData, pDecryptedDataLength);
      if (retCode != CKR_OK)
      {
         // if error here, must release allocated memory.
         free(*pDecryptedData);
         *pDecryptedData = NULL;
         *pDecryptedDataLength = 0;

         printf("C_Decrypt error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:       CK_BBOOL P11_BuildCKEncMecanism(P11_ENCRYPTION_MECH* sign_mech, CK_MECHANISM_PTR  sEncMech)
*/
CK_BBOOL P11_BuildCKEncMecanism(P11_ENCRYPTION_MECH* encryption_mech, CK_MECHANISM_PTR  sEncMech)
{
   // Set enc mecansim value
   sEncMech->mechanism = encryption_mech->ckMechType;

   // check the unwrap mecanism type
   switch (encryption_mech->ckMechType)
   {
   case CKM_AES_ECB:
   case CKM_AES_KWP:
   case CKM_AES_KW:
   case CKM_DES_ECB:
   case CKM_DES3_ECB:
   case CKM_RSA_PKCS:
      sEncMech->pParameter = NULL;
      sEncMech->usParameterLen = 0;
      break;
   case CKM_AES_CBC:
   case CKM_AES_CBC_PAD:
   case CKM_AES_CFB8:
   case CKM_AES_CFB128:
   case CKM_AES_OFB:
   case CKM_AES_CBC_PAD_IPSEC:
      if (encryption_mech->aes_param.pIv == NULL)
      {
         printf("P11_BuildCKEncMecanism : IV is missing\n");
         return CK_FALSE;
      }
      // Init the sIV buffer and size
      sEncMech->pParameter = encryption_mech->aes_param.pIv;
      sEncMech->usParameterLen = AES_IV_LENGTH;
      break;
   case CKM_DES_CBC:
   case CKM_DES_CBC_PAD:
   case CKM_DES3_CBC:
   case CKM_DES3_CBC_PAD:
      // Init the sIV buffer and size
      sEncMech->pParameter = encryption_mech->des_param.pIv;
      sEncMech->usParameterLen = DES_IV_LENGTH;
      break;

   case CKM_AES_GCM:
      // Init the sIV buffer and size
      sEncMech->pParameter = &encryption_mech->aes_gcm_param;
      sEncMech->usParameterLen = sizeof(CK_GCM_PARAMS);
      break;
   case CKM_RSA_PKCS_OAEP:
      // push CK_RSA_PKCS_OAEP_PARAMS from sEncryptTemplate
      sEncMech->pParameter = &encryption_mech->rsa_oeap_param;
      sEncMech->usParameterLen = sizeof(CK_RSA_PKCS_OAEP_PARAMS);
      break;
   default:
      printf("P11_BuildCKEncMecanism : Invalid Mecanism : %i", encryption_mech->ckMechType);
      return CK_FALSE;
   };

   return CK_TRUE;
}

/*
    FUNCTION:       CK_BBOOL P11_BuildCKSignMecanism(P11_SIGN_MECH* sign_mech, CK_MECHANISM_PTR  sEncMech)
*/
CK_BBOOL P11_BuildCKSignMecanism(P11_SIGN_MECH* sign_mech, CK_MECHANISM_PTR  sEncMech)
{
   // Set enc mecansim value
   sEncMech->mechanism = sign_mech->ckMechType;

   switch (sign_mech->ckMechType)
   {
   case CKM_AES_CMAC:
      sEncMech->pParameter = sign_mech->aes_param.pIv;
      if (sEncMech->pParameter != NULL)
      {
         sEncMech->usParameterLen = AES_IV_LENGTH;
      }
      else
      {
         sEncMech->usParameterLen = 0;
      }
      break;
   case CKM_DES3_CMAC:
   case CKM_DES_MAC:
   case CKM_DES3_MAC:
      sEncMech->pParameter = sign_mech->des_param.pIv;
      if (sEncMech->pParameter != NULL)
      {
         sEncMech->usParameterLen = DES_IV_LENGTH;
      }
      else
      {
         sEncMech->usParameterLen = 0;
      }
      break;
   case CKM_RSA_PKCS_PSS:
   case CKM_SHA1_RSA_PKCS_PSS:
   case CKM_SHA256_RSA_PKCS_PSS:
   case CKM_SHA384_RSA_PKCS_PSS:
   case CKM_SHA512_RSA_PKCS_PSS:
      sEncMech->pParameter = &sign_mech->rsa_pss_param;
      sEncMech->usParameterLen = sizeof(CK_RSA_PKCS_PSS_PARAMS);
      break;
   case CKM_ML_DSA:
      sEncMech->pParameter = &sign_mech->ml_dsa_param;
      sEncMech->usParameterLen = sizeof(CK_SIGN_ADDITIONAL_CONTEXT);
      break;
   default:
      /* RSA PKCS, ECDSA, EdDSA, HMAC, HSS, and other no-parameter sign mechs. */
      sEncMech->pParameter = NULL;
      sEncMech->usParameterLen = 0;
      break;
   };

   return CK_TRUE;
}

/*
    FUNCTION:       CK_BBOOL P11_EncryptData(P11_ENCRYPT_TEMPLATE* sEncryptTemplate, CK_CHAR_PTR * pDecryptedData, CK_ULONG_PTR pDecryptedDataLength)
*/
CK_BBOOL P11_SignData(P11_SIGNATURE_TEMPLATE* sSignTemplate, CK_CHAR_PTR* pSignauture, CK_ULONG_PTR pSignautureLength)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      sEncMech = { 0 };
   CK_ULONG          uExpectedEncryptionSize = 0;
   CK_BBOOL          bIsAllocate = CK_FALSE;

   do
   {
      if (P11_BuildCKSignMecanism(sSignTemplate->sign_mech, &sEncMech) == CK_FALSE)
      {
         break;
      }

      // Call sign init fonction
      retCode = P11Functions->C_SignInit(hSession, &sEncMech, sSignTemplate->hSignatureKey);
      if (retCode != CKR_OK)
      {
         break;
      } 


      // Call sign Fonction to get the size of encrypted data
      retCode = P11Functions->C_Sign(hSession, sSignTemplate->sInputData, sSignTemplate->sInputDataLength, NULL, &uExpectedEncryptionSize);
      if (retCode != CKR_OK)
      {
         break;
      }

      // check if a buffer is already provided in input. If not allocate memory
      if (!((*pSignauture != NULL) && (*pSignautureLength >= uExpectedEncryptionSize)))
      {
         // Allocate Buffer of the size of data
         *pSignauture = malloc(uExpectedEncryptionSize);

         // check if allocation is ok
         if (*pSignauture == NULL)
         {
            break;
         }
         bIsAllocate = CK_TRUE;
      }



      // Call sign Fonction to get the size of encrypted data
      *pSignautureLength = uExpectedEncryptionSize;
      retCode = P11Functions->C_Sign(hSession, sSignTemplate->sInputData, sSignTemplate->sInputDataLength, *pSignauture, pSignautureLength);
      if (retCode != CKR_OK)
      {
         if (bIsAllocate == CK_TRUE)
         {
            free(*pSignauture);
            *pSignauture = NULL;
            *pSignautureLength = 0;
         }
         break;
      }


      return CK_TRUE;

   } while (FALSE);

   printf("C_Sign error code : %s \n", P11Util_DisplayErrorName(retCode));

   return CK_FALSE;
}

/*
    FUNCTION:       CK_BBOOL P11_VerifyData(...)
*/
CK_BBOOL P11_VerifyData(P11_SIGNATURE_TEMPLATE* sSignTemplate, CK_CHAR_PTR pSignature, CK_ULONG uSignatureLength, CK_RV* pRv)
{
   CK_RV        retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM sEncMech = { 0 };

   if (pRv != NULL)
   {
      *pRv = CKR_GENERAL_ERROR;
   }

   do
   {
      if ((sSignTemplate == NULL) || (sSignTemplate->sign_mech == NULL) ||
         (pSignature == NULL) || (uSignatureLength == 0))
      {
         break;
      }

      if (P11_BuildCKSignMecanism(sSignTemplate->sign_mech, &sEncMech) == CK_FALSE)
      {
         break;
      }

      retCode = P11Functions->C_VerifyInit(hSession, &sEncMech, sSignTemplate->hSignatureKey);
      if (retCode != CKR_OK)
      {
         break;
      }

      retCode = P11Functions->C_Verify(hSession, sSignTemplate->sInputData, sSignTemplate->sInputDataLength,
         pSignature, uSignatureLength);
      if (pRv != NULL)
      {
         *pRv = retCode;
      }
      if (retCode != CKR_OK)
      {
         break;
      }

      return CK_TRUE;

   } while (FALSE);

   if (pRv != NULL)
   {
      *pRv = retCode;
   }
   printf("C_Verify error code : %s \n", P11Util_DisplayErrorName(retCode));
   return CK_FALSE;
}

/*
    FUNCTION:       CK_BBOOL P11_DeriveKey(P11_DERIVETEMPLATE* sDeriveTemplate, CK_OBJECT_HANDLE_PTR hKey, CK_BBOOL bDisplay)
*/
CK_BBOOL P11_DeriveKey(P11_DERIVETEMPLATE* sDeriveTemplate, CK_OBJECT_HANDLE_PTR hKey, CK_BBOOL bDisplay)
{

   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      sDeriveMech = { 0 };
   CK_ULONG          uTemplateSize = 16;
   CK_OBJECT_HANDLE  hDerivedKey = 0;
   
   CK_ATTRIBUTE SymKeyTemplate[20] = {
   {CKA_CLASS,             &sDeriveTemplate->sDerivedClass,       sizeof(CK_OBJECT_CLASS)},
   {CKA_KEY_TYPE,          &sDeriveTemplate->sderivedKeyType,     sizeof(CK_KEY_TYPE)},
   {CKA_VALUE_LEN,         &sDeriveTemplate->sderivedKeyLength,   sizeof(CK_LONG)},
   {CKA_TOKEN,             &sDeriveTemplate->bCKA_Token,          sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &sDeriveTemplate->bCKA_Sensitive,      sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &sDeriveTemplate->bCKA_Private,        sizeof(CK_BBOOL)},
   {CKA_ENCRYPT,           &sDeriveTemplate->bCKA_Encrypt,        sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &sDeriveTemplate->bCKA_Decrypt,        sizeof(CK_BBOOL)},
   {CKA_SIGN,              &sDeriveTemplate->bCKA_Sign,           sizeof(CK_BBOOL)},
   {CKA_VERIFY,            &sDeriveTemplate->bCKA_Verify,         sizeof(CK_BBOOL)},
   {CKA_WRAP,              &sDeriveTemplate->bCKA_Wrap,           sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &sDeriveTemplate->bCKA_Unwrap,         sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &sDeriveTemplate->bCKA_Derive,         sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &sDeriveTemplate->bCKA_Extractable,    sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &sDeriveTemplate->bCKA_Modifiable,     sizeof(CK_BBOOL)},
   {CKA_LABEL,             sDeriveTemplate->pDerivedKeyLabel,     (CK_ULONG)strlen(sDeriveTemplate->pDerivedKeyLabel)},
   };

   // Check if CKA id is given in paramter
   if (sDeriveTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      SymKeyTemplate[uTemplateSize].type = CKA_ID;
      SymKeyTemplate[uTemplateSize].pValue = sDeriveTemplate->pCKA_ID;
      SymKeyTemplate[uTemplateSize].usValueLen = sDeriveTemplate->uCKA_ID_Length;
      uTemplateSize++;
   }

   // check the derived key type
   switch (sDeriveTemplate->sDeriveMech->ckMechType)
   {
   case CKM_SHA1_KEY_DERIVATION:
   case CKM_SHA224_KEY_DERIVATION:
   case CKM_SHA256_KEY_DERIVATION:
   case CKM_SHA384_KEY_DERIVATION:
   case CKM_SHA512_KEY_DERIVATION:
   case CKM_SHA3_224_KEY_DERIVE:
   case CKM_SHA3_256_KEY_DERIVE:
   case CKM_SHA3_384_KEY_DERIVE:
   case CKM_SHA3_512_KEY_DERIVE:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = NULL;
      sDeriveMech.usParameterLen = 0;
      break;
   case CKM_PRF_KDF:
   case CKM_NIST_PRF_KDF:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = &sDeriveTemplate->sDeriveMech->sPrfKdfParams;
      sDeriveMech.usParameterLen = sizeof(CK_PRF_KDF_PARAMS);
      break;

   case CKM_ECDH1_DERIVE:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = &sDeriveTemplate->sDeriveMech->sEcdh1DeriveParams;
      sDeriveMech.usParameterLen = sizeof(CK_ECDH1_DERIVE_PARAMS);
      break;

   case CKM_AES_ECB_ENCRYPT_DATA:
   case CKM_DES_ECB_ENCRYPT_DATA:
   case CKM_DES3_ECB_ENCRYPT_DATA:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = &sDeriveTemplate->sDeriveMech->sKeyDerivationStringData;
      sDeriveMech.usParameterLen = sizeof(CK_KEY_DERIVATION_STRING_DATA);
      break;

   default:
      printf("C_DeriveKey unknown mecanism : %i \n", sDeriveTemplate->sDeriveMech->ckMechType);
      return CK_FALSE;
   }

   // derive the key
   retCode = P11Functions->C_DeriveKey(hSession,
      &sDeriveMech,
      sDeriveTemplate->hMasterKey,
      SymKeyTemplate,
      uTemplateSize,
      &hDerivedKey);

   // check if successfull
   if (retCode == CKR_OK)
   {
      if (bDisplay == CK_TRUE)
      {
         printf("Key successfully derived: handle is : %i, label is : %s \n", hDerivedKey, sDeriveTemplate->pDerivedKeyLabel);
      }

      if (hKey != NULL)
      {
         *hKey = hDerivedKey;
      }

      return CK_TRUE;
   }

   printf("C_DeriveKey error code : %s \n", P11Util_DisplayErrorName(retCode));

   return CK_FALSE;
}

/*
    FUNCTION:       CK_BBOOL P11_DeriveKeyAndWrap(P11_DERIVETEMPLATE* sDeriveTemplate, P11_WRAPTEMPLATE* sWrapTemplate, CK_BYTE_PTR pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen)
*/
CK_BBOOL P11_DeriveKeyAndWrap(P11_DERIVETEMPLATE* sDeriveTemplate, P11_WRAPTEMPLATE* sWrapTemplate, CK_BYTE_PTR * pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen)
{

   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      sDeriveMech = { 0 };
   CK_ULONG          uTemplateSize = 16;
   CK_OBJECT_HANDLE  hDerivedKey = 0;
   CK_LONG AllocateSize = 0;

   CK_MECHANISM      swrapMech = { 0 };


   CK_ATTRIBUTE SymKeyTemplate[20] = {
   {CKA_CLASS,             &sDeriveTemplate->sDerivedClass,       sizeof(CK_OBJECT_CLASS)},
   {CKA_KEY_TYPE,          &sDeriveTemplate->sderivedKeyType,     sizeof(CK_KEY_TYPE)},
   {CKA_VALUE_LEN,         &sDeriveTemplate->sderivedKeyLength,   sizeof(CK_LONG)},
   {CKA_TOKEN,             &sDeriveTemplate->bCKA_Token,          sizeof(CK_BBOOL)},
   {CKA_SENSITIVE,         &sDeriveTemplate->bCKA_Sensitive,      sizeof(CK_BBOOL)},
   {CKA_PRIVATE,           &sDeriveTemplate->bCKA_Private,        sizeof(CK_BBOOL)},
   {CKA_ENCRYPT,           &sDeriveTemplate->bCKA_Encrypt,        sizeof(CK_BBOOL)},
   {CKA_DECRYPT,           &sDeriveTemplate->bCKA_Decrypt,        sizeof(CK_BBOOL)},
   {CKA_SIGN,              &sDeriveTemplate->bCKA_Sign,           sizeof(CK_BBOOL)},
   {CKA_VERIFY,            &sDeriveTemplate->bCKA_Verify,         sizeof(CK_BBOOL)},
   {CKA_WRAP,              &sDeriveTemplate->bCKA_Wrap,           sizeof(CK_BBOOL)},
   {CKA_UNWRAP,            &sDeriveTemplate->bCKA_Unwrap,         sizeof(CK_BBOOL)},
   {CKA_DERIVE,            &sDeriveTemplate->bCKA_Derive,         sizeof(CK_BBOOL)},
   {CKA_EXTRACTABLE,       &sDeriveTemplate->bCKA_Extractable,    sizeof(CK_BBOOL)},
   {CKA_MODIFIABLE,        &sDeriveTemplate->bCKA_Modifiable,     sizeof(CK_BBOOL)},
   {CKA_LABEL,             sDeriveTemplate->pDerivedKeyLabel,     (CK_ULONG)strlen(sDeriveTemplate->pDerivedKeyLabel)},
   };

   // Check if CKA id is given in paramter
   if (sDeriveTemplate->pCKA_ID != NULL)
   {
      // push CKA id in PubTemplate
      SymKeyTemplate[uTemplateSize].type = CKA_ID;
      SymKeyTemplate[uTemplateSize].pValue = sDeriveTemplate->pCKA_ID;
      SymKeyTemplate[uTemplateSize].usValueLen = sDeriveTemplate->uCKA_ID_Length;
      uTemplateSize++;
   }

   // check the derived key type
   switch (sDeriveTemplate->sDeriveMech->ckMechType)
   {
   case CKM_SHA1_KEY_DERIVATION:
   case CKM_SHA224_KEY_DERIVATION:
   case CKM_SHA256_KEY_DERIVATION:
   case CKM_SHA384_KEY_DERIVATION:
   case CKM_SHA512_KEY_DERIVATION:
   case CKM_SHA3_224_KEY_DERIVE:
   case CKM_SHA3_256_KEY_DERIVE:
   case CKM_SHA3_384_KEY_DERIVE:
   case CKM_SHA3_512_KEY_DERIVE:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = NULL;
      sDeriveMech.usParameterLen = 0;
      break;
   case CKM_PRF_KDF:
   case CKM_NIST_PRF_KDF:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = &sDeriveTemplate->sDeriveMech->sPrfKdfParams;
      sDeriveMech.usParameterLen = sizeof(CK_PRF_KDF_PARAMS);
      break;

   case CKM_ECDH1_DERIVE:
      sDeriveMech.mechanism = sDeriveTemplate->sDeriveMech->ckMechType;
      sDeriveMech.pParameter = &sDeriveTemplate->sDeriveMech->sEcdh1DeriveParams;
      sDeriveMech.usParameterLen = sizeof(CK_ECDH1_DERIVE_PARAMS);
      break;

   default:
      printf("P11_DeriveKeyAndWrap unknown mecanism : %i \n", sDeriveTemplate->sDeriveMech->ckMechType);
      return CK_FALSE;
   }

   // 
   AllocateSize = MAX((sDeriveTemplate->sderivedKeyLength + AES_256_KEY_LENGTH), P11_GetObjectSize(sWrapTemplate->hWrappingKey));
   *pulWrappedKeyLen = AllocateSize;
   // Allocate a buffer of the size of the key + extra
   *pWrappedKey = malloc(AllocateSize);
   if (*pWrappedKey == NULL)
   {
      printf("P11_DeriveKeyAndWrap general error : cannot allocate memory \n");
      return CK_FALSE;
   }

   if (P11_BuildCKEncMecanism(sWrapTemplate->wrap_key_mech, &swrapMech) == CK_FALSE)
   {
      return CK_FALSE;
   }


   //CA_DeriveKeyAndWrap
   // derive and wrap the key
   retCode = SfntFunctions->CA_DeriveKeyAndWrap(hSession,
      &sDeriveMech,
      sDeriveTemplate->hMasterKey,
      SymKeyTemplate,
      uTemplateSize,
      &swrapMech,
      sWrapTemplate->hWrappingKey,
      *pWrappedKey,
      pulWrappedKeyLen);

   // check if successfull
   if (retCode == CKR_OK)
   {
      return CK_TRUE;
   }

   printf("P11_DeriveKeyAndWrap error code : %s \n", P11Util_DisplayErrorName(retCode));

   return CK_FALSE;
}

/*
    FUNCTION:       CK_BBOOL P11_KeyAgreement(CK_OBJECT_HANDLE hPrivateKey, CK_BYTE_PTR sPublicData, CK_ULONG sPublicDataSize, CK_BYTE_PTR * sSharedSecret, CK_ULONG_PTR sSharedSecretLength)
*/
CK_BBOOL P11_KeyAgreement(CK_OBJECT_HANDLE hPrivateKey, CK_BYTE_PTR sPublicData, CK_ULONG sPublicDataSize, CK_BYTE_PTR * sSharedSecret, CK_ULONG_PTR sSharedSecretLength)
{
   P11_DERIVETEMPLATE      sDeriveTemplate = { 0 };
   P11_DERIVE_MECH         sDeriveMech = { 0 };
   P11_WRAPTEMPLATE        sWrapTemplate = { 0 };
   P11_ENCRYPTION_MECH     sEncMech = { 0 };
   P11_ENCRYPT_TEMPLATE    sEncrypt = { 0 };
   CK_BYTE_PTR             sWrappedSharedSecret = NULL;
   CK_ULONG                lWrappedSharedSecretLength = 0;
   CK_BBOOL                bResult = CK_FALSE;

   do
   {

      // Generate the sharesecret with ECDH
      sDeriveTemplate.sDerivedClass = CKO_SECRET_KEY;
      sDeriveTemplate.sderivedKeyType = CKK_GENERIC_SECRET;
      sDeriveTemplate.sderivedKeyLength = sPublicDataSize >> 1; // here shared secret length is the size of the x coordinate of the shared secret point
      sDeriveTemplate.hMasterKey = hPrivateKey;
      sDeriveTemplate.bCKA_Extractable = CK_TRUE;
      sDeriveTemplate.bCKA_Token = CK_FALSE;
      sDeriveTemplate.bCKA_Private = CK_TRUE;
      sDeriveTemplate.bCKA_Sensitive = CK_TRUE;
      sDeriveTemplate.pDerivedKeyLabel = "tmd_temp_sharesecret";
      sDeriveTemplate.sDeriveMech = &sDeriveMech;
      sDeriveTemplate.sDeriveMech->ckMechType = CKM_ECDH1_DERIVE;
      sDeriveTemplate.sDeriveMech->sEcdh1DeriveParams.kdf = CKD_NULL;
      sDeriveTemplate.sDeriveMech->sEcdh1DeriveParams.pSharedData = NULL;
      sDeriveTemplate.sDeriveMech->sEcdh1DeriveParams.pPublicData = sPublicData;
      sDeriveTemplate.sDeriveMech->sEcdh1DeriveParams.ulPublicDataLen = sPublicDataSize;

      // generate a AES 256 session wrap key (use to encrypt clear key value)
      sWrapTemplate.hWrappingKey = P11_GenerateAESWrapKey(CK_FALSE, AES_256_KEY_LENGTH, "AES_KEY_WRAP_KEY_KA");
      sWrapTemplate.skeyType = CKK_AES;
      sWrapTemplate.sClass = CKO_SECRET_KEY;
      sWrapTemplate.wrap_key_mech = &sEncMech;
      sWrapTemplate.wrap_key_mech->ckMechType = CKM_AES_KWP;

      // Derive and wrap the share secret
      if (P11_DeriveKeyAndWrap(&sDeriveTemplate, &sWrapTemplate, &sWrappedSharedSecret, &lWrappedSharedSecretLength) == CK_FALSE)
      {
         break;
      }

      // decrypt the share secret
      sEncrypt.encryption_mech = &sEncMech;
      sEncrypt.hEncyptiontKey = sWrapTemplate.hWrappingKey;
      sEncrypt.sInputData = sWrappedSharedSecret;
      sEncrypt.sInputDataLength = lWrappedSharedSecretLength;
      if (P11_DecryptData(&sEncrypt, sSharedSecret, sSharedSecretLength) == CK_FALSE)
      {
         break;
      }

      bResult = CK_TRUE;

   }while(FALSE);

   // free memory
   if (sWrappedSharedSecret != NULL)
   {
      free(sWrappedSharedSecret);
   };

   // delete wrap key
   P11_DeleteObject(sWrapTemplate.hWrappingKey);

   return bResult;
}


/*
    FUNCTION:       CK_BBOOL P11_DigestKey(P11_HASH_MECH* sHash, CK_OBJECT_HANDLE  hKey)
*/
CK_BBOOL P11_DigestKey(P11_HASH_MECH* sHash, CK_OBJECT_HANDLE  hKey)
{
   CK_RV             retCode = CKR_DEVICE_ERROR;
   CK_MECHANISM      sDigestKeyMech = { 0 };
   CK_LONG           uLength = TEMP_BUFFER_SIZE;
   do
   {
      sDigestKeyMech.mechanism = sHash->ckMechType;

      retCode = P11Functions->C_DigestInit(hSession, &sDigestKeyMech);
      if (retCode != CKR_OK)
      {
         printf("C_DigestInit error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      retCode = P11Functions->C_DigestKey(hSession, hKey);

      if (retCode != CKR_OK)
      {
         printf("C_DigestKey error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      retCode = P11Functions->C_DigestFinal(hSession, &pTempBuffer[0], &uLength);
      if (retCode != CKR_OK)
      {
         printf("C_DigestFinal error code : %s \n", P11Util_DisplayErrorName(retCode));
         break;
      }

      // display the digest value
      str_DisplayByteArraytoString("DigestKey Value = ", pTempBuffer, uLength);

      return CK_TRUE;

   } while (FALSE);

   return CK_FALSE;
}


/*
    FUNCTION:        CK_BBOOL P11_ComputeKCV(BYTE bKCVMethod, CK_OBJECT_HANDLE  hKey, CK_CHAR_PTR pKcvBuffer)
*/
 CK_BBOOL P11_ComputeKCV(CK_BYTE bKCVMethod, CK_OBJECT_HANDLE  hKey, CK_CHAR_PTR * pKcvBuffer)
{
    CK_RV                     retCode = CKR_DEVICE_ERROR;
    CK_MECHANISM              sMech = { 0 };
    P11_SIGN_MECH             sSignMech = { 0 };
    P11_ENCRYPTION_MECH       sEncMech = { 0 };
    CK_CHAR                   sInputData[16] = { 0 };
    CK_ULONG                  sSigbDataLengh = 0;
    CK_BBOOL                  bRestoreAttribute = CK_FALSE;
    CK_BBOOL                  bResult;
    P11_SIGNATURE_TEMPLATE    sSignatureTemplate = { 0 };
    P11_ENCRYPT_TEMPLATE      sEncryptionTemplate = { 0 };
    CK_OBJECT_CLASS           sClass = 0;
    CK_KEY_TYPE               skeyType = 0;
    CK_MECHANISM_TYPE         ckMechTypeMac = 0;
    CK_MECHANISM_TYPE         ckMechTypeEnc = 0;
    CK_MECHANISM_TYPE         ckMechTypehMac = 0;
    CK_ULONG                  uInputLengh = 0;

    sClass = P11_GetObjectClass(hKey);

    // check class
    if (sClass != CKO_SECRET_KEY)
    {
       printf("error : unsupported key class : %s\n", P11Util_DisplayClassName(sClass));
       return CK_FALSE;
    }


    // check key type
    skeyType = P11_GetKeyType(hKey);
    switch (skeyType)
    {
    case CKK_AES:
       ckMechTypeMac = CKM_AES_CMAC;
       ckMechTypeEnc = CKM_AES_ECB;
       uInputLengh = AES_BLOCK_LENGTH;
       break;
    case CKK_DES:
       ckMechTypeMac = CKM_DES_MAC;
       ckMechTypeEnc = CKM_DES_ECB;
       uInputLengh = DES_BLOCK_LENGTH;
       break;
    case CKK_DES2:
    case CKK_DES3:
       ckMechTypeMac = CKM_DES3_MAC;
       ckMechTypeEnc = CKM_DES3_ECB;
       uInputLengh = DES_BLOCK_LENGTH;
       break;
    case CKK_GENERIC_SECRET:
       ckMechTypehMac = CKM_SHA256_HMAC;
       uInputLengh = 0;
       break;
    default:
       printf("P11_ComputeKCV error : unsuported key type : %s\n", P11Util_DisplayKeyTypeName(skeyType));
       return CK_FALSE;
    }

    // check kcv method
    switch (bKCVMethod)
    {
    case KCV_GP:

       if (skeyType == CKK_AES)
       {
          // Global platform method need a buffer set to 0101...0101
          for (CK_BYTE bLoop = 0; bLoop < sizeof(sInputData); bLoop++)
          {
             sInputData[bLoop] = 0x01;
          }

       }
       // continue with cmac
    case KCV_PCI:

       // in case of AES, do a signature
       if (skeyType == CKK_AES)
       {
          // use cmac signature
          sSignatureTemplate.hSignatureKey = hKey;
          sSignatureTemplate.sClass = sClass;
          sSignatureTemplate.skeyType = skeyType;
          sSignatureTemplate.sInputData = sInputData;
          sSignatureTemplate.sInputDataLength = uInputLengh;
          sSignMech.aes_param.pIv = NULL;
          sSignMech.ckMechType = ckMechTypeMac;

          sSignatureTemplate.sign_mech = &sSignMech;

          // Check if key has attribute CKA_SIGN
          if (P11_GetBooleanAttribute(hKey, CKA_SIGN) == CK_FALSE)
          {
             if (P11_SetAttributeBoolean(hKey, CKA_SIGN, CK_TRUE) == CK_FALSE)
             {
                printf("P11_ComputeKCV error : Sign attribute is not set\n ");
                break;
             }
             bRestoreAttribute = CK_TRUE;
          }

          bResult = P11_SignData(&sSignatureTemplate, pKcvBuffer, &sSigbDataLengh);

          // restore sign attribute
          if (bRestoreAttribute == CK_TRUE)
          {
             P11_SetAttributeBoolean(hKey, CKA_SIGN, CK_FALSE);
          }


          if (bResult == FALSE)
          {
             break;
          }
          return CK_TRUE;
       }

       // in case on DES, continue and perform an encryption

    case KCV_PKCS11:

       // Check if key has attribute CKA_ENCRYPT
       if (P11_GetBooleanAttribute(hKey, CKA_ENCRYPT) == CK_FALSE)
       {
          if (P11_SetAttributeBoolean(hKey, CKA_ENCRYPT, CK_TRUE) == CK_FALSE)
          {
             printf("P11_ComputeKCV error : Encrypt attribute is not set\n ");
             break;
          }
          bRestoreAttribute = CK_TRUE;
       }

       // use encryption
       sEncryptionTemplate.hEncyptiontKey = hKey;
       sEncryptionTemplate.sClass = sClass;
       sEncryptionTemplate.skeyType = skeyType;
       sEncryptionTemplate.sInputData = sInputData;
       sEncryptionTemplate.sInputDataLength = uInputLengh;
       sEncMech.aes_param.pIv = NULL;
       sEncMech.ckMechType = ckMechTypeEnc;
       sEncryptionTemplate.encryption_mech = &sEncMech;

       bResult = P11_EncryptData(&sEncryptionTemplate, pKcvBuffer, &sSigbDataLengh);

       // always restore encrypt attribute
       if (bRestoreAttribute == CK_TRUE)
       {
          P11_SetAttributeBoolean(hKey, CKA_ENCRYPT, CK_FALSE);
       }

       // check if error happens during encryption
       if (bResult == CK_FALSE)
       {
          break;
       }

       return CK_TRUE;

    case KCV_HMAC_256:
       // use cmac signature
       sSignatureTemplate.hSignatureKey = hKey;
       sSignatureTemplate.sClass = sClass;
       sSignatureTemplate.skeyType = skeyType;
       sSignatureTemplate.sInputData = sInputData;
       sSignatureTemplate.sInputDataLength = uInputLengh;
       sSignMech.aes_param.pIv = NULL;
       sSignMech.ckMechType = ckMechTypehMac;

       sSignatureTemplate.sign_mech = &sSignMech;

       // Check if key has attribute CKA_SIGN
       if (P11_GetBooleanAttribute(hKey, CKA_SIGN) == CK_FALSE)
       {
          if (P11_SetAttributeBoolean(hKey, CKA_SIGN, CK_TRUE) == CK_FALSE)
          {
             printf("P11_ComputeKCV error : Sign attribute is not set\n ");
             break;
          }
          bRestoreAttribute = CK_TRUE;
       }

       bResult = P11_SignData(&sSignatureTemplate, pKcvBuffer, &sSigbDataLengh);

       // restore sign attribute
       if (bRestoreAttribute == CK_TRUE)
       {
          P11_SetAttributeBoolean(hKey, CKA_SIGN, CK_FALSE);
       }

       if (bResult == FALSE)
       {
          break;
       }
       return CK_TRUE;


    default:
       printf("P11_ComputeKCV error : unknown KCV method\n ");
       break;
    }

   return CK_FALSE;
}

/*
    FUNCTION:         CK_BBOOL P11_GenerateRandom(CK_BYTE_PTR pbBuffer, CK_ULONG uLength)
*/
 CK_BBOOL P11_GenerateRandom(CK_BYTE_PTR pbBuffer, CK_ULONG uLength)
 {
    CK_RV             retCode = CKR_DEVICE_ERROR;
    do
    {
       // generate random from HSM
       retCode = P11Functions->C_GenerateRandom(hSession, pbBuffer, uLength);

       if (retCode != CKR_OK)
       {
          break;
       }

       // no error
       return CK_TRUE;

    } while (FALSE);
    
    // print error code
    printf("C_GenerateRandom error code : %s \n", P11Util_DisplayErrorName(retCode));
    return CK_FALSE;
 }

/*
    FUNCTION:         CK_BBOOL P11_GenerateMechIv(P11_ENCRYPTION_MECH* encryption_mech)
*/
CK_BBOOL P11_GenerateMechIv(P11_ENCRYPTION_MECH* encryption_mech)
{
   CK_ULONG          uLength;

   switch (encryption_mech->ckMechType)
   {
   case CKM_AES_CBC:
   case CKM_AES_CBC_PAD:
   case CKM_AES_CBC_PAD_IPSEC:
   case CKM_AES_CFB8:
   case CKM_AES_CFB128:
   case CKM_AES_OFB:
      uLength = AES_IV_LENGTH;
      break;
   case CKM_AES_GCM:
      uLength = AES_GCM_IV_MIN_LENGTH;
      break;
   default:
      return CK_TRUE;
   }

   if (P11_GenerateRandom(encryption_mech->sIvBuffer, uLength) == CK_FALSE)
   {
      return CK_FALSE;
   }

   if (encryption_mech->ckMechType == CKM_AES_GCM)
   {
      encryption_mech->aes_gcm_param.pIv = encryption_mech->sIvBuffer;
      encryption_mech->aes_gcm_param.ulIvLen = uLength;
      encryption_mech->aes_gcm_param.ulIvBits = uLength << 3;
   }
   else
   {
      encryption_mech->aes_param.pIv = encryption_mech->sIvBuffer;
      encryption_mech->aes_param.ulIvLen = uLength;
   }
   encryption_mech->bAutoIv = CK_TRUE;
   encryption_mech->bHsmIv = CK_FALSE;

   return CK_TRUE;
}

/*
    FUNCTION:         CK_BBOOL P11_GetMechIv(P11_ENCRYPTION_MECH* encryption_mech, CK_CHAR_PTR* pIv, CK_ULONG_PTR pIvLength)
*/
CK_BBOOL P11_GetMechIv(P11_ENCRYPTION_MECH* encryption_mech, CK_CHAR_PTR* pIv, CK_ULONG_PTR pIvLength)
{
   switch (encryption_mech->ckMechType)
   {
   case CKM_AES_CBC:
   case CKM_AES_CBC_PAD:
   case CKM_AES_CBC_PAD_IPSEC:
   case CKM_AES_CFB8:
   case CKM_AES_CFB128:
   case CKM_AES_OFB:
      *pIv = encryption_mech->aes_param.pIv;
      *pIvLength = AES_IV_LENGTH;
      break;
   case CKM_AES_GCM:
      *pIv = encryption_mech->aes_gcm_param.pIv;
      *pIvLength = encryption_mech->aes_gcm_param.ulIvLen;
      break;
   default:
      return CK_FALSE;
   }

   return ((*pIv != NULL) && (*pIvLength != 0)) ? CK_TRUE : CK_FALSE;
}
