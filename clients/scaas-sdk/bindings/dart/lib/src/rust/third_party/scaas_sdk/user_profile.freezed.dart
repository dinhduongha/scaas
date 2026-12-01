// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'user_profile.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$ImportSource {

 Object get field0;



@override
bool operator ==(Object other) {
  final _this = this as ImportSource;
  return identical(this, other) || (other.runtimeType == runtimeType&&other is ImportSource&&const DeepCollectionEquality().equals(other.field0, _this.field0));
}


@override
int get hashCode {
  final _this = this as ImportSource;
  return Object.hash(runtimeType,const DeepCollectionEquality().hash(_this.field0));
}

@override
String toString() {
  final _this = this as ImportSource;
  return 'ImportSource(field0: ${_this.field0})';
}


}

/// @nodoc
class $ImportSourceCopyWith<$Res>  {
$ImportSourceCopyWith(ImportSource _, $Res Function(ImportSource) __);
}


/// Adds pattern-matching-related methods to [ImportSource].
extension ImportSourcePatterns on ImportSource {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ImportSource_Path value)?  path,TResult Function( ImportSource_Bytes value)?  bytes,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ImportSource_Path() when path != null:
return path(_that);case ImportSource_Bytes() when bytes != null:
return bytes(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ImportSource_Path value)  path,required TResult Function( ImportSource_Bytes value)  bytes,}){
final _that = this;
switch (_that) {
case ImportSource_Path():
return path(_that);case ImportSource_Bytes():
return bytes(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ImportSource_Path value)?  path,TResult? Function( ImportSource_Bytes value)?  bytes,}){
final _that = this;
switch (_that) {
case ImportSource_Path() when path != null:
return path(_that);case ImportSource_Bytes() when bytes != null:
return bytes(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String field0)?  path,TResult Function( Uint8List field0)?  bytes,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ImportSource_Path() when path != null:
return path(_that.field0);case ImportSource_Bytes() when bytes != null:
return bytes(_that.field0);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String field0)  path,required TResult Function( Uint8List field0)  bytes,}) {final _that = this;
switch (_that) {
case ImportSource_Path():
return path(_that.field0);case ImportSource_Bytes():
return bytes(_that.field0);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String field0)?  path,TResult? Function( Uint8List field0)?  bytes,}) {final _that = this;
switch (_that) {
case ImportSource_Path() when path != null:
return path(_that.field0);case ImportSource_Bytes() when bytes != null:
return bytes(_that.field0);case _:
  return null;

}
}

}

/// @nodoc


class ImportSource_Path extends ImportSource {
  const ImportSource_Path(this.field0): super._();
  

@override final  String field0;

/// Create a copy of ImportSource
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ImportSource_PathCopyWith<ImportSource_Path> get copyWith => _$ImportSource_PathCopyWithImpl<ImportSource_Path>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ImportSource_Path&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'ImportSource.path(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $ImportSource_PathCopyWith<$Res> implements $ImportSourceCopyWith<$Res> {
  factory $ImportSource_PathCopyWith(ImportSource_Path value, $Res Function(ImportSource_Path) _then) = _$ImportSource_PathCopyWithImpl;
@useResult
$Res call({
 String field0
});




}
/// @nodoc
class _$ImportSource_PathCopyWithImpl<$Res>
    implements $ImportSource_PathCopyWith<$Res> {
  _$ImportSource_PathCopyWithImpl(this._self, this._then);

  final ImportSource_Path _self;
  final $Res Function(ImportSource_Path) _then;

/// Create a copy of ImportSource
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(ImportSource_Path(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ImportSource_Bytes extends ImportSource {
  const ImportSource_Bytes(this.field0): super._();
  

@override final  Uint8List field0;

/// Create a copy of ImportSource
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ImportSource_BytesCopyWith<ImportSource_Bytes> get copyWith => _$ImportSource_BytesCopyWithImpl<ImportSource_Bytes>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ImportSource_Bytes&&const DeepCollectionEquality().equals(other.field0, field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,const DeepCollectionEquality().hash(field0));
}

@override
String toString() {
    return 'ImportSource.bytes(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $ImportSource_BytesCopyWith<$Res> implements $ImportSourceCopyWith<$Res> {
  factory $ImportSource_BytesCopyWith(ImportSource_Bytes value, $Res Function(ImportSource_Bytes) _then) = _$ImportSource_BytesCopyWithImpl;
@useResult
$Res call({
 Uint8List field0
});




}
/// @nodoc
class _$ImportSource_BytesCopyWithImpl<$Res>
    implements $ImportSource_BytesCopyWith<$Res> {
  _$ImportSource_BytesCopyWithImpl(this._self, this._then);

  final ImportSource_Bytes _self;
  final $Res Function(ImportSource_Bytes) _then;

/// Create a copy of ImportSource
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(ImportSource_Bytes(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as Uint8List,
  ));
}


}

/// @nodoc
mixin _$ProfileUnlock {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ProfileUnlock);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ProfileUnlock()';
}


}

/// @nodoc
class $ProfileUnlockCopyWith<$Res>  {
$ProfileUnlockCopyWith(ProfileUnlock _, $Res Function(ProfileUnlock) __);
}


/// Adds pattern-matching-related methods to [ProfileUnlock].
extension ProfileUnlockPatterns on ProfileUnlock {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ProfileUnlock_Passphrase value)?  passphrase,TResult Function( ProfileUnlock_Platform value)?  platform,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ProfileUnlock_Passphrase() when passphrase != null:
return passphrase(_that);case ProfileUnlock_Platform() when platform != null:
return platform(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ProfileUnlock_Passphrase value)  passphrase,required TResult Function( ProfileUnlock_Platform value)  platform,}){
final _that = this;
switch (_that) {
case ProfileUnlock_Passphrase():
return passphrase(_that);case ProfileUnlock_Platform():
return platform(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ProfileUnlock_Passphrase value)?  passphrase,TResult? Function( ProfileUnlock_Platform value)?  platform,}){
final _that = this;
switch (_that) {
case ProfileUnlock_Passphrase() when passphrase != null:
return passphrase(_that);case ProfileUnlock_Platform() when platform != null:
return platform(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( ArcSecretBytes field0)?  passphrase,TResult Function()?  platform,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ProfileUnlock_Passphrase() when passphrase != null:
return passphrase(_that.field0);case ProfileUnlock_Platform() when platform != null:
return platform();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( ArcSecretBytes field0)  passphrase,required TResult Function()  platform,}) {final _that = this;
switch (_that) {
case ProfileUnlock_Passphrase():
return passphrase(_that.field0);case ProfileUnlock_Platform():
return platform();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( ArcSecretBytes field0)?  passphrase,TResult? Function()?  platform,}) {final _that = this;
switch (_that) {
case ProfileUnlock_Passphrase() when passphrase != null:
return passphrase(_that.field0);case ProfileUnlock_Platform() when platform != null:
return platform();case _:
  return null;

}
}

}

/// @nodoc


class ProfileUnlock_Passphrase extends ProfileUnlock {
  const ProfileUnlock_Passphrase(this.field0): super._();
  

 final  ArcSecretBytes field0;

/// Create a copy of ProfileUnlock
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ProfileUnlock_PassphraseCopyWith<ProfileUnlock_Passphrase> get copyWith => _$ProfileUnlock_PassphraseCopyWithImpl<ProfileUnlock_Passphrase>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ProfileUnlock_Passphrase&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'ProfileUnlock.passphrase(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $ProfileUnlock_PassphraseCopyWith<$Res> implements $ProfileUnlockCopyWith<$Res> {
  factory $ProfileUnlock_PassphraseCopyWith(ProfileUnlock_Passphrase value, $Res Function(ProfileUnlock_Passphrase) _then) = _$ProfileUnlock_PassphraseCopyWithImpl;
@useResult
$Res call({
 ArcSecretBytes field0
});




}
/// @nodoc
class _$ProfileUnlock_PassphraseCopyWithImpl<$Res>
    implements $ProfileUnlock_PassphraseCopyWith<$Res> {
  _$ProfileUnlock_PassphraseCopyWithImpl(this._self, this._then);

  final ProfileUnlock_Passphrase _self;
  final $Res Function(ProfileUnlock_Passphrase) _then;

/// Create a copy of ProfileUnlock
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(ProfileUnlock_Passphrase(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as ArcSecretBytes,
  ));
}


}

/// @nodoc


class ProfileUnlock_Platform extends ProfileUnlock {
  const ProfileUnlock_Platform(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ProfileUnlock_Platform);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ProfileUnlock.platform()';
}


}




// dart format on
