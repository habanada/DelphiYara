// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
/*
   DelphiYara  |  native helpers for libyara.dll
   MIT License. The helpers are compiled together with the source of YARA (BSD 3-Clause, VirusTotal) into libyara.dll.

   YARA reports a match with pointers to structures (YR_RULE, YR_STRING, YR_MATCH, YR_SCAN_CONTEXT) whose layout depends on the version and on the build. A Delphi
   program that declared them would break with the next version of YARA. These functions are the stable side of the border: they take the pointers that the callback of
   a scan gets and give back plain values through callbacks. The Delphi code needs no structure of YARA.
*/
#include <string.h>
#include <stdint.h>
#include <yara.h>

#define YRD_API __declspec(dllexport)

// the version of this interface (it grows when a function is added)
#define YRD_INTERFACE_VERSION 1

typedef void (*YRD_TEXT_CALLBACK)(const char* text, void* user_data);
typedef void (*YRD_META_CALLBACK)(const char* name, int type, int64_t number, const char* text, void* user_data);
typedef void (*YRD_MATCH_CALLBACK)(
    const char* string_identifier,
    int64_t offset,
    int match_length,
    const uint8_t* data,
    int data_length,
    int xor_key,
    void* user_data);

YRD_API int yrd_interface_version(void)
{
  return YRD_INTERFACE_VERSION;
}

// the version of YARA that is inside: "4.6.0"
YRD_API const char* yrd_yara_version(void)
{
  return YR_VERSION;
}

YRD_API const char* yrd_rule_identifier(const YR_RULE* rule)
{
  return rule != NULL ? rule->identifier : NULL;
}

YRD_API const char* yrd_rule_namespace(const YR_RULE* rule)
{
  return (rule != NULL && rule->ns != NULL) ? rule->ns->name : NULL;
}

// RULE_FLAGS_PRIVATE 1, RULE_FLAGS_GLOBAL 2
YRD_API int yrd_rule_flags(const YR_RULE* rule)
{
  return rule != NULL ? rule->flags : 0;
}

YRD_API void yrd_rule_tags(const YR_RULE* rule, YRD_TEXT_CALLBACK callback, void* user_data)
{
  const char* tag;
  if (rule == NULL || callback == NULL)
    return;
  yr_rule_tags_foreach(rule, tag)
  {
    callback(tag, user_data);
  }
}

// type: 1 integer, 2 string, 3 boolean (for a boolean the number is 0 or 1)
YRD_API void yrd_rule_metas(const YR_RULE* rule, YRD_META_CALLBACK callback, void* user_data)
{
  YR_META* meta;
  if (rule == NULL || callback == NULL)
    return;
  yr_rule_metas_foreach(rule, meta)
  {
    callback(meta->identifier, meta->type, meta->integer, meta->type == META_TYPE_STRING ? meta->string : NULL, user_data);
  }
}

// every match of every string of the rule, as the context of the scan holds them
YRD_API void yrd_rule_matches(YR_SCAN_CONTEXT* context, const YR_RULE* rule, YRD_MATCH_CALLBACK callback, void* user_data)
{
  YR_STRING* string;
  YR_MATCH* match;
  if (context == NULL || rule == NULL || callback == NULL)
    return;
  yr_rule_strings_foreach(rule, string)
  {
    for (match = context->matches[string->idx].head; match != NULL; match = match->next)
    {
      if (match->is_private)
        continue;
      callback(string->identifier, match->base + match->offset, match->match_length, match->data, match->data_length, match->xor_key, user_data);
    }
  }
}

// the number of strings that the rule has (matched or not)
YRD_API int yrd_rule_string_count(const YR_RULE* rule)
{
  YR_STRING* string;
  int count = 0;
  if (rule == NULL)
    return 0;
  yr_rule_strings_foreach(rule, string)
  {
    count++;
  }
  return count;
}
