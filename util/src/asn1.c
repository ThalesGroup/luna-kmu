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

#define _ASN1_C

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "p11.h"
#include "asn1.h"


#define LENGTH_TAG_ONE_BYTE      0x81
#define LENGTH_TAG_TWO_BYTE      0x82

#define LENGTH_128               (CK_ULONG)(0x0080)
#define LENGTH_256               (CK_ULONG)(0x0100)
#define LENGTH_64K               (CK_ULONG)(0x10000)


#define ASN1_WORKING_BUFFER_SIZE    10240 // enough for all keys

CK_CHAR           asn1_BuildBuffer[ASN1_WORKING_BUFFER_SIZE];
CK_ULONG          asn1_BuildBufferoffset;
CK_ULONG          asn1_BuildBufferSize;
CK_BBOOL          asn1_BuildError;

#define           ASN1_MAX_TLV_LEVEL             10
CK_CHAR_PTR       asn1_CheckBuffer;
CK_ULONG          asn1_CheckBufferoffset;
CK_ULONG          asn1_CheckBufferSize;
CK_ULONG          asn1_CheckOffsetValue[ASN1_MAX_TLV_LEVEL];
CK_ULONG          asn1_CheckLengthValue[ASN1_MAX_TLV_LEVEL];
CK_BYTE           asn1_CheckLevel;


/*
    FUNCTION:        CK_BBOOL asn1_Build_Init(CK_LONG uSize)
*/
CK_BBOOL asn1_Build_Init()
{
   asn1_BuildBufferoffset = ASN1_WORKING_BUFFER_SIZE;
   asn1_BuildBufferSize = 0;
   asn1_BuildError = CK_FALSE;
   memset(asn1_BuildBuffer, 0, ASN1_WORKING_BUFFER_SIZE);
   return CK_TRUE;
}

/*
    FUNCTION:        CK_BBOOL asn1_Build_IsOk()
    Return CK_FALSE if the data did not fit in the buffer since the last call to asn1_Build_Init
*/
CK_BBOOL asn1_Build_IsOk()
{
   return (asn1_BuildError == CK_FALSE) ? CK_TRUE : CK_FALSE;
}

/*
    FUNCTION:        static CK_BBOOL asn1_Build_Push(const CK_CHAR* data, CK_ULONG size)
    Every write in the build buffer is done here. The data is added before the current data
*/
static CK_BBOOL asn1_Build_Push(const CK_CHAR* data, CK_ULONG size)
{
   // the offset is also the number of free bytes
   if ((asn1_BuildError == CK_TRUE) || (size > asn1_BuildBufferoffset) || ((data == NULL) && (size != 0)))
   {
      asn1_BuildError = CK_TRUE;
      return CK_FALSE;
   }

   if (size != 0)
   {
      asn1_BuildBufferoffset -= size;
      asn1_BuildBufferSize += size;
      memcpy(&asn1_BuildBuffer[asn1_BuildBufferoffset], data, size);
   }
   return CK_TRUE;
}

/*
    FUNCTION:        CK_CHAR_PTR asn1_BuildGetBuffer()
*/
CK_CHAR_PTR asn1_BuildGetBuffer()
{
   return &asn1_BuildBuffer[asn1_BuildBufferoffset];
}

/*
    FUNCTION:        CK_ULONG asn1_GetBufferSize()
*/
CK_ULONG asn1_GetBufferSize()
{
   // incomplete data must not be used
   if (asn1_BuildError == CK_TRUE)
   {
      return 0;
   }
   return asn1_BuildBufferSize;
}

/*
    FUNCTION:        CK_ULONG asn1_Build_tl(CK_BYTE tag, CK_ULONG uSize)
*/
CK_ULONG asn1_Build_tl(CK_BYTE tag, CK_ULONG size)
{
   CK_ULONG uCurrentTlvSize = asn1_BuildBufferSize;
   CK_CHAR  sHeader[4];
   CK_ULONG uHeaderSize = 0;

   // if tag integer
   if (tag == TAG_INTEGER)
   {
      // if the last byte is greater than 128, add zero to set integer positive
      if ((asn1_BuildBufferoffset < ASN1_WORKING_BUFFER_SIZE) && (asn1_BuildBuffer[asn1_BuildBufferoffset] >= 0x80))
      {
         // add null byte
         size += asn1_BuildNullByte();
      }
   }
   // if tag bit string add null byte
   if (tag == TAG_BITSTRING)
   {
      size += asn1_BuildNullByte();
   }

   sHeader[uHeaderSize++] = tag;
   if (size < LENGTH_128)
   {
      sHeader[uHeaderSize++] = (CK_CHAR)size;
   }
   else if (size < LENGTH_256)
   {
      sHeader[uHeaderSize++] = LENGTH_TAG_ONE_BYTE;
      sHeader[uHeaderSize++] = (CK_CHAR)size;
   }
   else if (size < LENGTH_64K)
   {
      sHeader[uHeaderSize++] = LENGTH_TAG_TWO_BYTE;
      sHeader[uHeaderSize++] = (CK_CHAR)(size >> 8);
      sHeader[uHeaderSize++] = (CK_CHAR)size;
   }
   else
   {
      // length not supported
      asn1_BuildError = CK_TRUE;
   }
   asn1_Build_Push(sHeader, uHeaderSize);

   // return uSize of this TLV
   return (asn1_BuildBufferSize - uCurrentTlvSize);
}

/*
    FUNCTION:        CK_ULONG asn1_Build_tlv(CK_BYTE tag,CK_CHAR_PTR data, CK_ULONG uSize)
*/
CK_ULONG asn1_Build_tlv(CK_BYTE tag, CK_CHAR_PTR data, CK_ULONG size)
{
   CK_ULONG uCurrentTlvSize = asn1_BuildBufferSize;

   // copy the data to the end of the buffer
   asn1_Build_Push(data, size);

   asn1_Build_tl(tag, size);

   // return uSize of this TLV
   return (asn1_BuildBufferSize - uCurrentTlvSize);
}

/*
    FUNCTION:        CK_ULONG asn1_Build_tlv_Long(CK_BYTE tag, CK_ULONG Value)
*/
CK_ULONG asn1_Build_tlv_Long(CK_BYTE tag, CK_ULONG Value)
{
   CK_ULONG size = 0;
   CK_ULONG uCurrentTlvSize = asn1_BuildBufferSize;
   CK_CHAR  sValue[4];
   CK_ULONG uLoop;

   if (Value < 0xFF)
   {
      size = 1;
   }
   else if (Value < 0xFFFF)
   {
      size = 2;
   }
   else if (Value < 0xFFFFFF)
   {
      size = 3;
   }
   else
   {
      size = 4;
   }

   // the value is in big endian
   for (uLoop = 0; uLoop < size; uLoop++)
   {
      sValue[uLoop] = (CK_CHAR)(Value >> (8 * (size - 1 - uLoop)));
   }
   asn1_Build_Push(sValue, size);

   asn1_Build_tl(tag, size);

   // return uSize of this TLV
   return (asn1_BuildBufferSize - uCurrentTlvSize);
}

/*
    FUNCTION:        CK_ULONG asn1_Build_tlv(CK_BYTE tag,CK_CHAR_PTR data, CK_ULONG uSize)
*/
CK_ULONG asn1_Build_t(CK_CHAR_PTR data, CK_ULONG size)
{
   CK_ULONG uCurrentTlvSize = asn1_BuildBufferSize;

   // copy the data to the end of the buffer
   asn1_Build_Push(data, size);

   // return uSize of this TLV
   return (asn1_BuildBufferSize - uCurrentTlvSize);
}

/*
    FUNCTION:        CK_ULONG asn1_BuildNullByte()
*/
CK_ULONG asn1_BuildNullByte()
{
   CK_CHAR sNull[1] = { 0x00 };

   asn1_Build_Push(sNull, sizeof(sNull));

   return 1;
}

/*
    FUNCTION:        void asn1_Check_SetTlv(CK_CHAR_PTR data, CK_ULONG uSize)
*/
CK_BBOOL asn1_Check_SetTlv(CK_CHAR_PTR data, CK_ULONG size)
{
   asn1_CheckBuffer = data;
   asn1_CheckBufferoffset = 0;

   // check buffer size is not 0
   if (size == 0)
   {
      return CK_FALSE;
   }

   // Check Length vs buffer size
   if (size > ASN1_WORKING_BUFFER_SIZE)
   {
      return CK_FALSE;
   }
   asn1_CheckBufferSize = size;
   asn1_CheckLevel = 0;
   memset(asn1_CheckOffsetValue, 0, sizeof(asn1_CheckOffsetValue));
   memset(asn1_CheckLengthValue, 0, sizeof(asn1_CheckLengthValue));

   return CK_TRUE;

}

/*
    FUNCTION:        CK_BBOOL asn1_Check_t(CK_CHAR_PTR data, CK_ULONG uSize)
*/
CK_BBOOL asn1_Check_t(CK_BYTE tag)
{
   CK_ULONG    uSize;
   CK_BYTE     bTagLen;
   CK_ULONG    uCurrentSize;
   CK_ULONG    uLimit = asn1_CheckBufferSize;
   CK_ULONG    uParentEnd;
   CK_ULONG    uRemaining;
   CK_CHAR_PTR pTlv;

   do
   {
      if (asn1_CheckLevel >= ASN1_MAX_TLV_LEVEL)
      {
         break;
      }

      // the tlv must be in the buffer, and in the value of the upper level
      if (asn1_CheckLevel != 0)
      {
         uParentEnd = asn1_CheckOffsetValue[asn1_CheckLevel - 1] + asn1_CheckLengthValue[asn1_CheckLevel - 1];
         if (uParentEnd < uLimit)
         {
            uLimit = uParentEnd;
         }
      }

      // tag and first length byte must be present
      if ((asn1_CheckBufferoffset >= uLimit) || ((uLimit - asn1_CheckBufferoffset) < 2))
      {
         break;
      }
      uRemaining = uLimit - asn1_CheckBufferoffset;
      pTlv = &asn1_CheckBuffer[asn1_CheckBufferoffset];

      // Check tag match
      if (pTlv[0] != tag)
      {
         break;
      }

      // check Length
      bTagLen = pTlv[1];
      if (bTagLen < LENGTH_128)
      {
         // get the size
         uSize = (CK_ULONG)bTagLen;
         uCurrentSize = 2;
      }
      else if ((bTagLen == LENGTH_TAG_ONE_BYTE) && (uRemaining >= 3))
      {
         // get the size
         uSize = (CK_ULONG)pTlv[2];
         uCurrentSize = 3;
      }
      else if ((bTagLen == LENGTH_TAG_TWO_BYTE) && (uRemaining >= 4))
      {
         // get the size
         uSize = ((CK_ULONG)pTlv[2] << 8) + (CK_ULONG)pTlv[3];
         uCurrentSize = 4;
      }
      else
      {
         break;
      }

      // the value must be complete
      if (uSize > (uRemaining - uCurrentSize))
      {
         break;
      }

      // if tag string, check the null byte
      if (tag == TAG_BITSTRING)
      {
         if ((uSize == 0) || (pTlv[uCurrentSize] != 0x00))
         {
            break;
         }
         uCurrentSize++;
         uSize--;
      }

      // if tag integer, check the null byte
      if ((tag == TAG_INTEGER) && (uSize >= 2))
      {
         // check value zero, and if next byte is greater than 128
         if ((pTlv[uCurrentSize] == 0x00) && (pTlv[uCurrentSize + 1] > 0x80))
         {
            // if positive, increment value offset
            uCurrentSize++;
            uSize--;
         }
      }

      // Set offset to data
      asn1_CheckOffsetValue[asn1_CheckLevel] = asn1_CheckBufferoffset + uCurrentSize;
      asn1_CheckLengthValue[asn1_CheckLevel] = uSize;

      return CK_TRUE;


   } while (FALSE);

   return CK_FALSE;
}

/*
    FUNCTION:        CK_BBOOL asn1_Check_tl(CK_CHAR_PTR data, CK_ULONG uSize)
*/
CK_BBOOL asn1_Check_tl(CK_BYTE tag)
{
   CK_ULONG uCurrentSize = 0;

   if (asn1_Check_t(tag) == CK_TRUE)
   {
      uCurrentSize = asn1_CheckOffsetValue[asn1_CheckLevel] + asn1_CheckLengthValue[asn1_CheckLevel];
      // check the size of tlv buffer mtach with size of T + L
      if (uCurrentSize == asn1_CheckBufferSize)
      {
         return CK_TRUE;
      }
   }

   return CK_FALSE;
}

/*
    FUNCTION:       CK_CHAR_PTR asn1_Check_GetCurrentValueBuffer()
*/
CK_CHAR_PTR asn1_Check_GetCurrentValueBuffer()
{
   return &asn1_CheckBuffer[asn1_CheckOffsetValue[asn1_CheckLevel]];
}

/*
    FUNCTION:       CK_BBOOL asn1_Check_GetCurrentValueLong(CK_ULONG_PTR pulInteger)
*/
CK_BBOOL asn1_Check_GetCurrentValueLong(CK_ULONG_PTR pulInteger)
{
   // asn1_Check_t already checked that the value is in the buffer
   CK_CHAR_PTR pValue = asn1_Check_GetCurrentValueBuffer();
   CK_ULONG    uLength = asn1_Check_GetCurrentValueLen();
   CK_ULONG    ulInteger = 0;
   CK_ULONG    uLoop;

   // only 1 to 4 bytes are supported
   if ((uLength == 0) || (uLength > 4))
   {
      return CK_FALSE;
   }

   // the value is in big endian
   for (uLoop = 0; uLoop < uLength; uLoop++)
   {
      ulInteger = (ulInteger << 8) + (CK_ULONG)pValue[uLoop];
   }

   *pulInteger = ulInteger;

   return CK_TRUE;
}

/*
    FUNCTION:        CK_CHAR_PTR asn1_Check_GetCurrentTagBuffer()
*/
CK_CHAR_PTR asn1_Check_GetCurrentTagBuffer()
{
   return &asn1_CheckBuffer[asn1_CheckBufferoffset];
}

/*
    FUNCTION:        CK_ULONG asn1_Check_GetCurrentValueLen()
*/
CK_ULONG asn1_Check_GetCurrentValueLen()
{
   return asn1_CheckLengthValue[asn1_CheckLevel];
}
/*
    FUNCTION:        CK_ULONG asn1_Check_GetCurrentTlvLen()
*/
CK_ULONG asn1_Check_GetCurrentTlvLen()
{
   return asn1_CheckLengthValue[asn1_CheckLevel] + asn1_CheckOffsetValue[asn1_CheckLevel] - asn1_CheckBufferoffset;
}

/*
    FUNCTION:        CK_BBOOL asn1_Check_StepIn()
*/
CK_BBOOL asn1_Check_StepIn()
{
   // check if level max not reached
   if ((asn1_CheckLevel + 1) >= ASN1_MAX_TLV_LEVEL)
   {
      return CK_FALSE;
   }
   asn1_CheckBufferoffset = asn1_CheckOffsetValue[asn1_CheckLevel];
   asn1_CheckLevel++;
   return CK_TRUE;
}

/*
    FUNCTION:        CK_BBOOL asn1_Check_StepIn()
*/
CK_BBOOL asn1_Check_StepOut()
{
   // if level zero, return error
   if (asn1_CheckLevel == 0)
   {
      return CK_FALSE;
   }

   asn1_CheckLevel--;
   asn1_CheckBufferoffset = asn1_CheckOffsetValue[asn1_CheckLevel];
   return CK_TRUE;
}

/*
    FUNCTION:        CK_BBOOL asn1_Check_Next(CK_BYTE tag)
*/
CK_BBOOL asn1_Check_Next(CK_BYTE tag)
{
   asn1_CheckBufferoffset = asn1_CheckOffsetValue[asn1_CheckLevel] + asn1_CheckLengthValue[asn1_CheckLevel];
   return asn1_Check_t(tag);
}
/*
    FUNCTION:        CK_BBOOL asn1_Check_NoNextTlv()
*/
CK_BBOOL asn1_Check_NoNextTlv()
{
   // if level zero, return error
   if (asn1_CheckLevel == 0)
   {
      if (asn1_CheckBufferSize == (asn1_CheckOffsetValue[asn1_CheckLevel] + asn1_CheckLengthValue[asn1_CheckLevel]))
      {
         return CK_TRUE;
      }
   }
   else
   {
      // check data offset offset + data length in current level is equal to the end offset of the upper level (upper level data offset + upper level data length)
      if ((asn1_CheckOffsetValue[asn1_CheckLevel - 1] + asn1_CheckLengthValue[asn1_CheckLevel - 1]) == (asn1_CheckOffsetValue[asn1_CheckLevel] + asn1_CheckLengthValue[asn1_CheckLevel]))
      {
         return CK_TRUE;
      }
   }

   return CK_FALSE;
}