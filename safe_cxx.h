/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

// The words -fsafe-cxx adds to the language. Any other build sees nothing.
//
// __unsafe: the body of this function (or the raw fields of this class) is not checked; its
// author vouches for it, and callers are still held to its signature.
#ifndef __SAFE_CXX__
#define __unsafe
#endif

// A smart pointer that may be null, which the checker otherwise assumes it is not.
#ifdef __SAFE_CXX__
#define ADB_NULLABLE _Nullable
#else
#define ADB_NULLABLE
#endif

// The result borrows this parameter (or, after a method's parameter list, the object).
#ifdef __clang__
#define ADB_LIFETIMEBOUND [[clang::lifetimebound]]
#else
#define ADB_LIFETIMEBOUND
#endif

// An owner class may hold raw pointers. Checked code cannot name those fields: it goes through the
// class's __unsafe accessors.
#ifdef __clang__
#define ADB_OWNER [[gsl::Owner]]
#else
#define ADB_OWNER
#endif
